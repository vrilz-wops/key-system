// Lapisan keamanan yang jalan SEBELUM semua route.
const MB = 1024 * 1024;
const LOGIN_LIMITS = {
    "/api/admin/login":  { kind: "fail_admin",  max: 5,  windowMs: 15 * 60 * 1000 },
    "/api/auth/login":   { kind: "fail_login",  max: 10, windowMs: 10 * 60 * 1000 },
    "/api/script/login": { kind: "fail_script", max: 10, windowMs: 10 * 60 * 1000 }
};
const BAD_PATH = /(\.(php|aspx?|jsp|cgi|env|sql|bak)$)|\/\.(git|env|aws|ssh)|\/(wp-admin|wp-login|phpmyadmin|xmlrpc)/i;
const BAD_UA = /sqlmap|nikto|nmap|masscan|acunetix|nessus|dirbuster|gobuster|wpscan|havij|nuclei|zgrab/i;
// Webhook dari server lain: dilindungi token/secret sendiri.
const EXTERNAL = new Set(["/api/borderpay/webhook", "/api/lootlabs/postback"]);

const deny = (status, message) => new Response(JSON.stringify({ success: false, message }), {
    status, headers: { "Content-Type": "application/json; charset=UTF-8", "Cache-Control": "no-store" }
});

function harden(response) {
    const r = new Response(response.body, response);
    r.headers.set("Strict-Transport-Security", "max-age=31536000; includeSubDomains");
    r.headers.set("X-Content-Type-Options", "nosniff");
    r.headers.set("X-Frame-Options", "DENY");
    r.headers.set("Referrer-Policy", "strict-origin-when-cross-origin");
    r.headers.set("Permissions-Policy", "camera=(), microphone=(), geolocation=()");
    r.headers.set("Content-Security-Policy", "frame-ancestors 'none'; object-src 'none'; base-uri 'self'");
    return r;
}

// Baca body dengan batas ukuran (header Content-Length bisa tidak ada / bohong).
async function limitBody(request, max) {
    if (Number(request.headers.get("Content-Length") || 0) > max) return null;
    const reader = request.body.getReader();
    const chunks = [];
    let size = 0;
    for (;;) {
        const { done, value } = await reader.read();
        if (done) break;
        size += value.byteLength;
        if (size > max) { await reader.cancel(); return null; }
        chunks.push(value);
    }
    return new Request(request, { body: await new Blob(chunks).arrayBuffer() });
}

export function secured(app, { ensureTables, clientIp }) {
    async function guard(request, env) {
        const url = new URL(request.url);
        const path = url.pathname;
        const method = request.method;
        const local = url.hostname === "localhost" || url.hostname === "127.0.0.1";

        // HTTP polos ditolak
        if (url.protocol === "http:" && !local) {
            if (method !== "GET" && method !== "HEAD") return deny(403, "Wajib HTTPS.");
            url.protocol = "https:";
            return Response.redirect(url.toString(), 301);
        }
        if (!["GET", "HEAD", "POST", "OPTIONS"].includes(method)) return deny(405, "Method not allowed.");
        if (BAD_PATH.test(path) || BAD_UA.test(request.headers.get("User-Agent") || "")) return deny(403, "Forbidden.");
        if (method === "OPTIONS") return new Response(null, { status: 204 }); // tanpa izin CORS lintas situs

        const isApi = path.startsWith("/api/");
        const ip = clientIp(request);

        // Anti flood (binding Rate Limiting Cloudflare)
        if (isApi && env.RL && ip && !EXTERNAL.has(path)) {
            const { success } = await env.RL.limit({ key: ip });
            if (!success) return deny(429, "Terlalu banyak request. Coba lagi sebentar.");
        }

        if (method === "POST") {
            // Website lain tidak boleh POST ke API ini. Script Roblox tidak kirim Origin, jadi aman.
            const origin = request.headers.get("Origin");
            if (origin && origin !== url.origin && !EXTERNAL.has(path)) return deny(403, "Origin ditolak.");

            if (request.body) {
                const big = path.startsWith("/api/admin/") && path !== "/api/admin/login" || path === "/api/ai/ask";
                request = await limitBody(request, big ? 8 * MB : 64 * 1024);
                if (!request) return deny(413, "Data terlalu besar.");
            }
        }

        // Anti brute force login: percobaan dicatat dulu, dihapus lagi kalau bukan password salah.
        const rule = method === "POST" && ip ? LOGIN_LIMITS[path] : null;
        if (!rule) return app.fetch(request, env);

        await ensureTables(env);
        const now = Date.now();
        const attempt = await env.DB.prepare(`INSERT INTO ip_events (ip, kind, created_at) VALUES (?, ?, ?)`)
            .bind(ip, rule.kind, now).run();
        const row = await env.DB.prepare(`SELECT COUNT(*) AS c FROM ip_events WHERE ip = ? AND kind = ? AND created_at >= ?`)
            .bind(ip, rule.kind, now - rule.windowMs).first();
        const forget = () => env.DB.prepare(`DELETE FROM ip_events WHERE rowid = ?`).bind(attempt.meta.last_row_id).run();

        if (Number(row?.c || 0) > rule.max) {
            await forget(); // supaya blokir tidak diperpanjang terus
            return deny(429, "Terlalu banyak percobaan login. Coba lagi nanti.");
        }
        const response = await app.fetch(request, env);
        if (response.status !== 401) await forget();
        return response;
    }

    return {
        scheduled: app.scheduled,
        async fetch(request, env, ctx) {
            try {
                return harden(await guard(request, env, ctx));
            } catch (e) {
                console.error("unhandled", e?.message);
                return harden(deny(500, "Terjadi kesalahan server."));
            }
        }
    };
}
