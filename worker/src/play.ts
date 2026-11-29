/**
 * Play Billing server-side purchase validation.
 *
 * Two modes in one endpoint:
 *  1. RTDN push  — Google Pub/Sub pushes purchase events here.
 *     Envelope: { message: { data: "<base64 JSON>", messageId, publishTime } }
 *     data = { packageName, SubscriptionNotification: { purchaseToken,
 *              subscriptionId, notificationType }, ... }
 *     We reply 204 quickly; heavy validation happens inline but errors are
 *     swallowed so Pub/Sub does not retry storms on transient issues.
 *
 *  2. App check  — the app posts { purchaseToken, productId } and receives
 *     the verified entitlement (tier, expiry, source) as JSON. The app's own
 *     Play query is the primary path; this is the cross-check + license
 *     issuance point for the Ed25519 channel.
 *
 * Requires secret: GOOGLE_PLAY_SERVICE_ACCOUNT_JSON (service-account key with
 * the Google Play Developer API linked in Play Console → Users & permissions,
 * plus the "Google Play Developer API" service enabled in the GCP project).
 */

interface RtdnEnvelope {
	message?: { data?: string; messageId?: string; publishTime?: string };
}

interface SubscriptionNotification {
	purchaseToken: string;
	subscriptionId?: string;
	notificationType?: number;
}

interface SubscriptionV2Response {
	startTime?: string;
	lineItems?: Array<{
		productId?: string;
		expiryTime?: string;
		autoRenewingPlan?: { autoRenew?: boolean };
	}>;
}

const ANDROIDPUBLISHER_SCOPE = "https://www.googleapis.com/auth/androidpublisher";
const TOKEN_URL = "https://oauth2.googleapis.com/token";
const ANDROIDPUBLISHER_AUD = "https://oauth2.googleapis.com/token";

function b64urlToJson(dataB64: string): SubscriptionNotification | null {
	try {
		const json = atob(dataB64.replace(/-/g, "+").replace(/_/g, "/"));
		const parsed = JSON.parse(json) as { SubscriptionNotification?: SubscriptionNotification };
		return parsed.SubscriptionNotification ?? null;
	} catch {
		return null;
	}
}

function base64UrlEncode(input: Uint8Array | string): string {
	const bytes = typeof input === "string" ? new TextEncoder().encode(input) : input;
	let binary = "";
	for (const b of bytes) binary += String.fromCharCode(b);
	return btoa(binary).replace(/\+/g, "-").replace(/\//g, "_").replace(/=+$/, "");
}

async function getAccessToken(serviceAccountJson: string): Promise<string> {
	const sa = JSON.parse(serviceAccountJson) as {
		client_email: string;
		private_key: string;
	};
	const now = Math.floor(Date.now() / 1000);
	const header = base64UrlEncode(JSON.stringify({ alg: "RS256", typ: "JWT" }));
	const claim = base64UrlEncode(JSON.stringify({
		iss: sa.client_email,
		scope: ANDROIDPUBLISHER_SCOPE,
		aud: ANDROIDPUBLISHER_AUD,
		iat: now,
		exp: now + 3600,
	}));
	const keyData = sa.private_key
		.replace(/-----BEGIN PRIVATE KEY-----/, "")
		.replace(/-----END PRIVATE KEY-----/, "")
		.replace(/\s+/g, "");
	const rawKey = Uint8Array.from(atob(keyData), (c) => c.charCodeAt(0));
	const key = await crypto.subtle.importKey(
		"pkcs8", rawKey, { name: "RSASSA-PKCS1-v1_5", hash: "SHA-256" },
		false, ["sign"]
	);
	const signature = base64UrlEncode(
		new Uint8Array(await crypto.subtle.sign("RSASSA-PKCS1-v1_5", key, new TextEncoder().encode(`${header}.${claim}`)))
	);
	const jwt = `${header}.${claim}.${signature}`;
	const res = await fetch(TOKEN_URL, {
		method: "POST",
		headers: { "Content-Type": "application/x-www-form-urlencoded" },
		body: new URLSearchParams({
			grant_type: "urn:ietf:params:oauth:grant-type:jwt-bearer",
			assertion: jwt,
		}),
	});
	if (!res.ok) throw new Error(`Google token exchange failed: ${res.status}`);
	const body = (await res.json()) as { access_token: string };
	return body.access_token;
}

export async function fetchSubscriptionV2(
	env: { GOOGLE_CLOUD_PROJECT?: string; PACKAGE_NAME?: string; GOOGLE_PLAY_SERVICE_ACCOUNT_JSON?: string },
	purchaseToken: string
): Promise<{ valid: boolean; productId?: string; expiryTime?: string; autoRenewing?: boolean; raw?: unknown }> {
	const packageName = env.PACKAGE_NAME || "com.embergard.app";
	if (!env.GOOGLE_PLAY_SERVICE_ACCOUNT_JSON) {
		return { valid: false };
	}
	try {
		const token = await getAccessToken(env.GOOGLE_PLAY_SERVICE_ACCOUNT_JSON);
		const url =
			`https://androidpublisher.googleapis.com/androidpublisher/v3/applications/${packageName}/purchases/subscriptionsv2/tokens/${encodeURIComponent(purchaseToken)}`;
		const res = await fetch(url, { headers: { Authorization: `Bearer ${token}` } });
		if (!res.ok) return { valid: false };
		const data = (await res.json()) as SubscriptionV2Response;
		const nowMs = Date.now();
		const active = (data.lineItems ?? []).find((li) => {
			if (!li.expiryTime) return false;
			return new Date(li.expiryTime).getTime() > nowMs;
		});
		return {
			valid: Boolean(active),
			productId: active?.productId ?? data.lineItems?.[0]?.productId,
			expiryTime: active?.expiryTime ?? data.lineItems?.[0]?.expiryTime,
			autoRenewing: active?.autoRenewingPlan?.autoRenew,
			raw: data,
		};
	} catch {
		return { valid: false };
	}
}

export function mapProductToTier(productId?: string): string {
	if (!productId) return "FREE";
	if (productId.includes("yearly") || productId.includes("annual")) return "PERSONAL_YEARLY";
	if (productId.includes("monthly")) return "PERSONAL_MONTHLY";
	if (productId.includes("pro")) return "PRO";
	return "PERSONAL";
}

export function respondJson(obj: unknown, status = 200): Response {
	return new Response(JSON.stringify(obj), {
		status,
		headers: { "Content-Type": "application/json", "Access-Control-Allow-Origin": "*" },
	});
}

/**
 * Entry point for the "/api/play/purchase" route.
 * Handles both Pub/Sub RTDN pushes and app-initiated checks.
 */
export async function handlePlayPurchase(
	request: Request,
	env: {
		PACKAGE_NAME?: string;
		GOOGLE_PLAY_SERVICE_ACCOUNT_JSON?: string;
		PLAY_LICENSES?: { get(key: string): Promise<string | null>; put(key: string, value: string, options?: { expirationTtl?: number }): Promise<void> };
	}
): Promise<Response> {
	let body: unknown;
	try {
		body = await request.json();
	} catch {
		return respondJson({ error: { message: "Invalid JSON" } }, 400);
	}

	// ── Mode 1: Pub/Sub RTDN push ───────────────────────────────
	const envelope = body as RtdnEnvelope;
	if (envelope && typeof envelope === "object" && envelope.message?.data) {
		const sub = b64urlToJson(envelope.message.data!);
		if (sub?.purchaseToken && env.GOOGLE_PLAY_SERVICE_ACCOUNT_JSON) {
			const verified = await fetchSubscriptionV2(env, sub.purchaseToken);
			if (env.PLAY_LICENSES) {
				try {
					await env.PLAY_LICENSES.put(
						sub.purchaseToken,
						JSON.stringify({
							valid: verified.valid,
							tier: mapProductToTier(verified.productId),
							productId: verified.productId,
							expiryTime: verified.expiryTime,
							autoRenewing: verified.autoRenewing,
							updatedAt: new Date().toISOString(),
						}),
						{ expirationTtl: 60 * 60 * 24 * 60 }
					);
				} catch {
					// KV failure must not block the 204 ACK
				}
			}
		}
		// Always ACK fast so Pub/Sub does not retry-storm the worker.
		return new Response(null, { status: 204 });
	}

	// ── Mode 2: app-initiated verification ──────────────────────
	const payload = body as { purchaseToken?: string; productId?: string };
	if (!payload?.purchaseToken) {
		return respondJson({ error: { message: "purchaseToken required" } }, 400);
	}
	const verified = await fetchSubscriptionV2(env, payload.purchaseToken);
	if (!verified.valid) {
		return respondJson({ valid: false, tier: "FREE" }, 200);
	}
	return respondJson({
		valid: true,
		tier: mapProductToTier(verified.productId),
		productId: verified.productId,
		expiryTime: verified.expiryTime,
		autoRenewing: verified.autoRenewing,
		source: "play_billing_server",
	});
}
