const TARGET_BASE = (Netlify.env.get("TARGET_DOMAIN") || "").replace(/\/$/, "");
const AUTH_KEY = Netlify.env.get("X_ACCESS_TOKEN"); // کلید مخفی شما

const STRIP_HEADERS = new Set([
  "host", "connection", "keep-alive", "proxy-authenticate",
  "proxy-authorization", "te", "trailer", "transfer-encoding",
  "upgrade", "forwarded", "x-forwarded-host", "x-forwarded-proto",
  "x-forwarded-port",
]);

export default async function handler(request) {
  // ۱. بررسی احراز هویت برای جلوگیری از استفاده غیرمجاز
  const providedKey = request.headers.get("x-access-token");
  if (!AUTH_KEY || providedKey !== AUTH_KEY) {
    return new Response("Forbidden", { status: 403 });
  }

  if (!TARGET_BASE) {
    return new Response("Misconfigured", { status: 500 });
  }

  try {
    const url = new URL(request.url);
    const targetUrl = TARGET_BASE + url.pathname + url.search;

    const headers = new Headers();
    let clientIp = null;

    // ۲. فیلترینگ و انتقال هدرها
    for (const [key, value] of request.headers) {
      const k = key.toLowerCase();
      if (STRIP_HEADERS.has(k) || k.startsWith("x-nf-") || k.startsWith("x-netlify-")) continue;
      if (k === "x-real-ip") { clientIp = value; continue; }
      if (k === "x-forwarded-for") { if (!clientIp) clientIp = value; continue; }
      headers.set(k, value);
    }

    if (clientIp) headers.set("x-forwarded-for", clientIp);

    const method = request.method;
    const fetchOptions = {
      method,
      headers,
      redirect: "manual",
      body: (method !== "GET" && method !== "HEAD") ? request.body : null
    };

    const upstream = await fetch(targetUrl, fetchOptions);

    // ۳. بازگشت پاسخ
    const responseHeaders = new Headers(upstream.headers);
    responseHeaders.delete("transfer-encoding");

    return new Response(upstream.body, {
      status: upstream.status,
      headers: responseHeaders,
    });
  } catch (error) {
    return new Response("Gateway Error", { status: 502 });
  }
}
