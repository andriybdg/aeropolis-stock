const SESSION_TTL_SECONDS = 28800;
const MAX_REQUEST_BYTES = 2 * 1024 * 1024;
const MAX_UNITS = 10000;

export default {
    async fetch(request, env) {
        const url = new URL(request.url);
        const origin = request.headers.get("Origin");

        try {
            if (request.method === "OPTIONS" && url.pathname.startsWith("/api/")) {
                assertAllowedOrigin(origin, env);
                return new Response(null, { status: 204, headers: corsHeaders(origin, env) });
            }

            if (url.pathname === "/auth/start" && request.method === "GET") {
                return await startOAuth(request, env);
            }
            if (url.pathname === "/auth/callback" && request.method === "GET") {
                return await finishOAuth(request, env);
            }

            if (url.pathname.startsWith("/api/")) {
                assertAllowedOrigin(origin, env);
                if (url.pathname === "/api/units" && request.method === "GET") {
                    return await getUnits(env, origin);
                }
                if (url.pathname === "/api/units" && request.method === "PUT") {
                    return await putUnits(request, env, origin);
                }
                if (url.pathname === "/api/auth/me" && request.method === "GET") {
                    const session = await requireSession(request, env);
                    return jsonResponse({ login: session.login }, 200, origin, env);
                }
                if (url.pathname === "/api/auth/logout" && request.method === "POST") {
                    const token = getBearerToken(request);
                    if (token) await env.AUTO_PUSH_SESSIONS.delete(`session:${token}`);
                    return jsonResponse({ ok: true }, 200, origin, env);
                }
            }

            return jsonResponse({ error: "Endpoint tidak ditemukan." }, 404, origin, env);
        } catch (error) {
            if (error instanceof HttpError) {
                return jsonResponse({ error: error.message }, error.status, origin, env);
            }
            console.error("Auto-Push Worker error:", error);
            return jsonResponse({ error: "Terjadi kesalahan pada backend Auto-Push." }, 500, origin, env);
        }
    }
};

class HttpError extends Error {
    constructor(status, message) {
        super(message);
        this.status = status;
    }
}

function assertAllowedOrigin(origin, env) {
    if (origin && origin !== env.APP_ORIGIN) {
        throw new HttpError(403, "Origin tidak diizinkan.");
    }
}

function corsHeaders(origin, env) {
    const headers = {
        "Access-Control-Allow-Methods": "GET, PUT, POST, OPTIONS",
        "Access-Control-Allow-Headers": "Authorization, Content-Type",
        "Access-Control-Max-Age": "86400",
        "Vary": "Origin"
    };
    if (origin && origin === env.APP_ORIGIN) {
        headers["Access-Control-Allow-Origin"] = origin;
    }
    return headers;
}

function jsonResponse(body, status, origin, env) {
    const headers = new Headers(corsHeaders(origin, env));
    headers.set("Content-Type", "application/json; charset=utf-8");
    headers.set("Cache-Control", "no-store");
    return new Response(JSON.stringify(body), { status, headers });
}

function redirectToApp(env, messageType, message) {
    const target = new URL(env.APP_REDIRECT_URL);
    target.hash = `${messageType}=${encodeURIComponent(message)}`;
    return Response.redirect(target.toString(), 302);
}

function randomToken() {
    const bytes = crypto.getRandomValues(new Uint8Array(32));
    return Array.from(bytes, byte => byte.toString(16).padStart(2, "0")).join("");
}

async function startOAuth(request, env) {
    if (!env.GITHUB_APP_CLIENT_ID || !env.APP_ORIGIN || !env.AUTO_PUSH_SESSIONS) {
        throw new HttpError(503, "Konfigurasi OAuth atau penyimpanan sesi belum lengkap.");
    }

    const state = randomToken();
    await env.AUTO_PUSH_SESSIONS.put(`oauth-state:${state}`, "valid", { expirationTtl: 600 });
    const callback = new URL("/auth/callback", request.url).toString();
    const authorize = new URL("https://github.com/login/oauth/authorize");
    authorize.searchParams.set("client_id", env.GITHUB_APP_CLIENT_ID);
    authorize.searchParams.set("redirect_uri", callback);
    authorize.searchParams.set("state", state);
    return Response.redirect(authorize.toString(), 302);
}

async function finishOAuth(request, env) {
    const url = new URL(request.url);
    const state = url.searchParams.get("state") || "";
    const stateKey = `oauth-state:${state}`;
    const validState = /^[a-f0-9]{64}$/.test(state)
        ? await env.AUTO_PUSH_SESSIONS.get(stateKey)
        : null;
    if (!validState) return redirectToApp(env, "github_error", "State OAuth tidak valid atau kedaluwarsa.");
    await env.AUTO_PUSH_SESSIONS.delete(stateKey);

    const code = url.searchParams.get("code");
    if (!code || url.searchParams.has("error")) {
        return redirectToApp(env, "github_error", "Otorisasi GitHub dibatalkan atau gagal.");
    }
    if (!env.GITHUB_APP_CLIENT_ID || !env.GITHUB_APP_CLIENT_SECRET) {
        return redirectToApp(env, "github_error", "Secret GitHub App belum dikonfigurasi.");
    }

    const callback = new URL("/auth/callback", request.url).toString();
    const tokenResponse = await fetch("https://github.com/login/oauth/access_token", {
        method: "POST",
        headers: {
            "Accept": "application/json",
            "Content-Type": "application/json"
        },
        body: JSON.stringify({
            client_id: env.GITHUB_APP_CLIENT_ID,
            client_secret: env.GITHUB_APP_CLIENT_SECRET,
            code,
            redirect_uri: callback
        })
    });
    if (!tokenResponse.ok) return redirectToApp(env, "github_error", "Pertukaran token GitHub gagal.");
    const tokenResult = await tokenResponse.json();
    if (!tokenResult.access_token) {
        return redirectToApp(env, "github_error", "GitHub tidak memberikan token akses.");
    }

    const userResponse = await fetch("https://api.github.com/user", {
        headers: githubHeaders(tokenResult.access_token)
    });
    if (!userResponse.ok) return redirectToApp(env, "github_error", "Tidak dapat memverifikasi akun GitHub.");
    const user = await userResponse.json();
    const sessionToken = randomToken();
    const expiresIn = Math.max(300, Math.min(Number(tokenResult.expires_in) || SESSION_TTL_SECONDS, SESSION_TTL_SECONDS));
    await env.AUTO_PUSH_SESSIONS.put(
        `session:${sessionToken}`,
        JSON.stringify({ accessToken: tokenResult.access_token, login: user.login }),
        { expirationTtl: expiresIn }
    );

    const target = new URL(env.APP_REDIRECT_URL);
    target.hash = `github_session=${sessionToken}`;
    return Response.redirect(target.toString(), 302);
}

function getBearerToken(request) {
    const authorization = request.headers.get("Authorization") || "";
    const match = authorization.match(/^Bearer ([a-f0-9]{64})$/i);
    return match ? match[1] : null;
}

async function requireSession(request, env) {
    const token = getBearerToken(request);
    if (!token) throw new HttpError(401, "Hubungkan akun GitHub terlebih dahulu.");
    const stored = await env.AUTO_PUSH_SESSIONS.get(`session:${token}`);
    if (!stored) throw new HttpError(401, "Sesi GitHub tidak valid atau sudah kedaluwarsa.");
    return JSON.parse(stored);
}

function githubHeaders(token) {
    return {
        "Accept": "application/vnd.github+json",
        "Authorization": `Bearer ${token}`,
        "X-GitHub-Api-Version": "2022-11-28",
        "User-Agent": "Aeropolis-Stock-Auto-Push"
    };
}

function githubContentsUrl(env, ref) {
    const path = env.GITHUB_DATA_PATH.split("/").map(encodeURIComponent).join("/");
    const url = new URL(
        `https://api.github.com/repos/${encodeURIComponent(env.GITHUB_OWNER)}/${encodeURIComponent(env.GITHUB_REPOSITORY)}/contents/${path}`
    );
    if (ref) url.searchParams.set("ref", ref);
    return url;
}

async function getUnits(env, origin) {
    const path = env.GITHUB_DATA_PATH.split("/").map(encodeURIComponent).join("/");
    const rawUrl = `https://raw.githubusercontent.com/${encodeURIComponent(env.GITHUB_OWNER)}/${encodeURIComponent(env.GITHUB_REPOSITORY)}/${encodeURIComponent(env.GITHUB_BRANCH)}/${path}`;
    const response = await fetch(rawUrl, { headers: { "Cache-Control": "no-cache" } });
    if (response.status === 404) return jsonResponse({ units: null, sha: null }, 200, origin, env);
    if (!response.ok) throw new HttpError(502, "Gagal membaca data stok dari GitHub.");

    const bytes = new Uint8Array(await response.arrayBuffer());
    let units;
    try {
        units = JSON.parse(new TextDecoder().decode(bytes));
    } catch (error) {
        throw new HttpError(502, "File data stok di GitHub bukan JSON yang valid.");
    }
    if (!Array.isArray(units)) throw new HttpError(502, "Format file data stok di GitHub tidak valid.");

    const prefix = new TextEncoder().encode(`blob ${bytes.byteLength}\0`);
    const gitBlob = new Uint8Array(prefix.length + bytes.length);
    gitBlob.set(prefix);
    gitBlob.set(bytes, prefix.length);
    const digest = new Uint8Array(await crypto.subtle.digest("SHA-1", gitBlob));
    const sha = Array.from(digest, byte => byte.toString(16).padStart(2, "0")).join("");
    return jsonResponse({ units, sha }, 200, origin, env);
}

function validateUnits(units) {
    if (!Array.isArray(units) || units.length > MAX_UNITS) {
        throw new HttpError(400, `Data harus berupa array dengan maksimal ${MAX_UNITS} unit.`);
    }
    const ids = new Set();
    const codes = new Set();
    for (const unit of units) {
        if (!unit || typeof unit !== "object" || Array.isArray(unit)) {
            throw new HttpError(400, "Format salah satu unit tidak valid.");
        }
        if (typeof unit.id !== "string" || !unit.id || typeof unit.code !== "string" || !unit.code ||
            typeof unit.towerKey !== "string" || typeof unit.floor !== "string" ||
            !["Available", "Reserved", "Sold"].includes(unit.status)) {
            throw new HttpError(400, "Data unit memiliki kode, tower, lantai, atau status yang tidak valid.");
        }
        if (ids.has(unit.id) || codes.has(unit.code)) {
            throw new HttpError(400, "ID dan kode unit harus unik.");
        }
        ids.add(unit.id);
        codes.add(unit.code);
        for (const field of ["lt", "lb", "price"]) {
            if (typeof unit[field] !== "number" || !Number.isFinite(unit[field]) || unit[field] < 0) {
                throw new HttpError(400, `Nilai ${field} harus berupa angka non-negatif.`);
            }
        }
        for (const field of ["type", "view"]) {
            if (typeof unit[field] !== "string") {
                throw new HttpError(400, `Nilai ${field} harus berupa teks.`);
            }
        }
    }
}

function bytesToBase64(bytes) {
    let binary = "";
    for (let offset = 0; offset < bytes.length; offset += 0x8000) {
        binary += String.fromCharCode(...bytes.subarray(offset, offset + 0x8000));
    }
    return btoa(binary);
}

async function putUnits(request, env, origin) {
    const session = await requireSession(request, env);
    const contentLength = Number(request.headers.get("Content-Length") || 0);
    if (contentLength > MAX_REQUEST_BYTES) throw new HttpError(413, "Ukuran data melebihi batas.");

    let rawBody;
    try {
        rawBody = await request.text();
    } catch (error) {
        throw new HttpError(400, "Body request tidak dapat dibaca.");
    }
    if (new TextEncoder().encode(rawBody).length > MAX_REQUEST_BYTES) {
        throw new HttpError(413, "Ukuran data melebihi batas.");
    }

    let body;
    try {
        body = JSON.parse(rawBody);
    } catch (error) {
        throw new HttpError(400, "Body request harus berupa JSON yang valid.");
    }
    if (!body || typeof body !== "object" || Array.isArray(body)) {
        throw new HttpError(400, "Body request harus berupa object JSON.");
    }
    validateUnits(body.units);
    if (body.sha !== null && body.sha !== undefined && !/^[a-f0-9]{40}$/.test(body.sha)) {
        throw new HttpError(400, "Versi data dasar tidak valid.");
    }

    const contentsUrl = githubContentsUrl(env, env.GITHUB_BRANCH);
    const currentResponse = await fetch(contentsUrl, { headers: githubHeaders(session.accessToken) });
    let currentSha = null;
    if (currentResponse.ok) {
        const current = await currentResponse.json();
        currentSha = current.sha;
    } else if (currentResponse.status !== 404) {
        throw new HttpError(502, "Tidak dapat memeriksa versi data stok di GitHub. Periksa akses Contents pada GitHub App.");
    }
    if ((body.sha || null) !== currentSha) {
        throw new HttpError(409, "Data GitHub berubah sejak terakhir dimuat. Perubahan lokal tetap tersimpan; ekspor atau salin sebelum memuat ulang.");
    }

    const contents = JSON.stringify(body.units, null, 2) + "\n";
    const bytes = new TextEncoder().encode(contents);
    if (bytes.length > MAX_REQUEST_BYTES) throw new HttpError(413, "Ukuran data stok melebihi batas.");
    const update = {
        message: "Update Aeropolis stock data",
        content: bytesToBase64(bytes),
        branch: env.GITHUB_BRANCH
    };
    if (currentSha) update.sha = currentSha;

    const updateResponse = await fetch(contentsUrl, {
        method: "PUT",
        headers: { ...githubHeaders(session.accessToken), "Content-Type": "application/json" },
        body: JSON.stringify(update)
    });
    if (!updateResponse.ok) {
        if (updateResponse.status === 409 || updateResponse.status === 422) {
            throw new HttpError(409, "GitHub menolak push karena ada perubahan bersamaan. Perubahan lokal tetap tersimpan; ekspor atau salin sebelum memuat ulang.");
        }
        if (updateResponse.status === 401 || updateResponse.status === 403 || updateResponse.status === 404) {
            throw new HttpError(502, "Push ditolak. Pastikan GitHub App terpasang pada repo dan memiliki izin Contents: Read and write.");
        }
        throw new HttpError(502, "GitHub gagal menyimpan data stok.");
    }
    const result = await updateResponse.json();
    return jsonResponse({ ok: true, sha: result.content.sha }, 200, origin, env);
}
