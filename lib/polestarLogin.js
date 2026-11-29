'use strict';

/**
 * Polestar ID login (Stand 11/2026).
 *
 * Ablauf:
 *  1. GET polestarid.eu.polestar.com/as/authorization.oauth2 (PingFederate)
 *     -> leitet seit ca. 11/2026 auf auth.polestar.com (Keycloak) weiter.
 *  2. Keycloak-Loginseite: "loginAction" aus kcContext lesen, username/password posten.
 *  3. Redirect-Kette zurück über PingFederate bis
 *     https://www.polestar.com/sign-in-callback?code=...
 *  4. Den Code tauscht der Aufrufer wie bisher am PingFederate-Token-Endpunkt.
 *
 * Fallback: liefert PingFederate noch die alte Loginseite, wird der alte Ablauf verwendet.
 */

const crypto = require('crypto');
const axios = require('axios').default;
const { CookieJar } = require('tough-cookie');

const CLIENT_ID = 'l3oopkc_10';
const REDIRECT_URI = 'https://www.polestar.com/sign-in-callback';
const PF_BASE = 'https://polestarid.eu.polestar.com';
const MAX_HOPS = 20;

/** URL fürs Log kürzen: nur Host + Pfad, keine Codes/Session-Parameter */
function safeUrl(u) {
    try {
        const x = new URL(u);
        return `${x.host}${x.pathname}`;
    } catch {
        return '(ungueltige URL)';
    }
}

function unescapeJsString(s) {
    return s
        .replace(/\\u0026/g, '&')
        .replace(/\\\//g, '/')
        .replace(/&amp;/g, '&');
}

/** Liest Felder aus dem Keycloak-kcContext einer Loginseite */
function parseKeycloakPage(html) {
    if (typeof html !== 'string') {
        return null;
    }
    const loginAction = html.match(/"loginAction"\s*:\s*"([^"]+)"/)?.[1];
    if (!loginAction && !html.includes('kcContext')) {
        return null;
    }
    // Fehlermeldung (z. B. falsches Passwort): "message": { "summary": "...", "type": "error" }
    const msgBlock = html.match(/"message"\s*:\s*\{([^}]*)\}/)?.[1] || '';
    return {
        loginAction: loginAction ? unescapeJsString(loginAction) : null,
        pageId: html.match(/"pageId"\s*:\s*"([^"]+)"/)?.[1] || null,
        messageType: msgBlock.match(/"type"\s*:\s*"([^"]+)"/)?.[1] || null,
        messageSummary: msgBlock.match(/"summary"\s*:\s*"([^"]+)"/)?.[1] || null,
    };
}

/**
 * Führt den Login durch und liefert { code, codeVerifier }.
 * Wirft einen Error mit verständlicher Meldung, wenn etwas schiefgeht.
 *
 * Eigene axios-Instanz mit expliziter Cookie-Verwaltung (unabhaengig von
 * axios-cookiejar-support, das hinter Proxys keine Cookies speichert).
 *
 * @param {{debug: Function, info: Function, warn: Function}} log
 * @param {string} email
 * @param {string} password
 * @param {string} [userAgent]
 */
async function polestarLogin(log, email, password, userAgent) {
    const jar = new CookieJar();
    const client = axios.create({
        timeout: 60000,
        headers: {
            'user-agent':
                userAgent ||
                'Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/144.0.0.0 Safari/537.36',
            'accept-language': 'de-DE,de;q=0.9',
        },
    });
    client.interceptors.request.use(async (config) => {
        const cookie = await jar.getCookieString(config.url);
        if (cookie) {
            config.headers.cookie = cookie;
        }
        return config;
    });
    client.interceptors.response.use(async (res) => {
        const setCookie = res.headers['set-cookie'];
        if (setCookie) {
            for (const c of setCookie) {
                await jar.setCookie(c, res.config.url, { ignoreError: true });
            }
        }
        return res;
    });

    const state = crypto.randomBytes(16).toString('hex');
    const codeVerifier = crypto.randomBytes(48).toString('base64url');
    const codeChallenge = crypto.createHash('sha256').update(codeVerifier).digest('base64url');

    const request = (method, url, data) =>
        client({
            method,
            url,
            data,
            headers: {
                accept: 'text/html,application/xhtml+xml,application/xml;q=0.9,*/*;q=0.8',
                ...(data ? { 'content-type': 'application/x-www-form-urlencoded' } : {}),
            },
            maxRedirects: 0,
            validateStatus: () => true,
        });

    /**
     * Folgt Weiterleitungen manuell (damit der Cookie-Jar bei jedem Schritt greift),
     * bis entweder der Callback mit ?code= erreicht ist oder eine Seite (200) kommt.
     */
    const follow = async (firstResponse, firstUrl) => {
        let res = firstResponse;
        let url = firstUrl;
        for (let hop = 0; hop < MAX_HOPS; hop++) {
            const location = res.headers?.location;
            log.debug(`[login] ${res.status} ${safeUrl(url)}${location ? ` -> ${safeUrl(new URL(location, url).href)}` : ''}`);
            if (res.status < 300 || res.status >= 400 || !location) {
                return { res, url };
            }
            const next = new URL(location, url).href;
            if (next.startsWith(REDIRECT_URI)) {
                const params = new URL(next).searchParams;
                if (params.get('error')) {
                    throw new Error(`Polestar meldet: ${params.get('error')} ${params.get('error_description') || ''}`.trim());
                }
                if (params.get('state') && params.get('state') !== state) {
                    throw new Error('State stimmt nicht ueberein');
                }
                return { code: params.get('code'), url: next };
            }
            url = next;
            res = await request('get', url);
        }
        throw new Error('Zu viele Weiterleitungen im Login-Ablauf');
    };

    // --- Schritt 1: Authorize ---
    const authUrl =
        `${PF_BASE}/as/authorization.oauth2?` +
        new URLSearchParams({
            client_id: CLIENT_ID,
            redirect_uri: REDIRECT_URI,
            response_type: 'code',
            scope: 'openid profile email customer:attributes customer:attributes:write',
            state,
            code_challenge: codeChallenge,
            code_challenge_method: 'S256',
            response_mode: 'query',
            acr_values: 'urn:volvoid:aal:bronze:any',
            language: 'de',
            market: 'de',
        }).toString();

    let step = await follow(await request('get', authUrl), authUrl);
    if (step.code) {
        // Noch gültige Session im Cookie-Jar
        return { code: step.code, codeVerifier };
    }

    // --- Fallback: alte PingFederate-Loginseite ---
    const html = typeof step.res.data === 'string' ? step.res.data : '';
    const pathToken = html.match(/action: "\/as\/([^/]+)\/resume/)?.[1];
    if (pathToken) {
        log.debug('[login] Alte PingFederate-Loginseite erkannt');
        const resumeUrl = `${PF_BASE}/as/${pathToken}/resume/as/authorization.ping?client_id=${CLIENT_ID}`;
        let res = await request('post', resumeUrl, new URLSearchParams({ 'pf.username': email, 'pf.pass': password }).toString());
        const uid = res.headers?.location?.match(/uid=([^&]+)/)?.[1];
        if (uid && !res.headers.location.includes('code=')) {
            log.info('Accepting updated Terms & Conditions...');
            res = await request('post', resumeUrl, new URLSearchParams({ 'pf.submit': 'true', subject: uid }).toString());
        }
        step = await follow(res, resumeUrl);
        if (step.code) {
            return { code: step.code, codeVerifier };
        }
        throw new Error('Login fehlgeschlagen (PingFederate) - Zugangsdaten pruefen');
    }

    // --- Schritt 2: Keycloak-Loginseite ---
    let page = parseKeycloakPage(html);
    if (!page?.loginAction) {
        throw new Error(`Unbekannte Loginseite (HTTP ${step.res.status}, ${safeUrl(step.url)})`);
    }
    log.debug(`[login] Keycloak-Seite: ${page.pageId}`);

    let res = await request(
        'post',
        page.loginAction,
        new URLSearchParams({ username: email, password, credentialId: '' }).toString(),
    );
    step = await follow(res, page.loginAction);

    // --- Schritt 3: Zwischenseiten (z. B. Nutzungsbedingungen) ---
    for (let round = 0; round < 3 && !step.code; round++) {
        page = parseKeycloakPage(typeof step.res.data === 'string' ? step.res.data : '');
        if (!page) {
            throw new Error(`Unerwartete Antwort nach Login (HTTP ${step.res.status}, ${safeUrl(step.url)})`);
        }
        log.debug(`[login] Keycloak-Seite: ${page.pageId}${page.messageSummary ? ` (${page.messageSummary})` : ''}`);

        if (page.pageId === 'login' || page.pageId === 'login-password' || page.pageId === 'login-username') {
            throw new Error(
                `Login abgelehnt: ${page.messageSummary || 'Zugangsdaten pruefen'}`,
            );
        }
        if (page.pageId === 'terms' && page.loginAction) {
            log.info('Accepting updated Terms & Conditions...');
            res = await request('post', page.loginAction, new URLSearchParams({ accept: '' }).toString());
            step = await follow(res, page.loginAction);
            continue;
        }
        throw new Error(
            `Polestar verlangt einen zusaetzlichen Schritt (Seite "${page.pageId}"${page.messageSummary ? `: ${page.messageSummary}` : ''}). ` +
                'Bitte einmal im Browser auf polestar.com anmelden und den Schritt abschliessen.',
        );
    }

    if (!step.code) {
        throw new Error('Login fehlgeschlagen - kein Autorisierungscode erhalten');
    }
    return { code: step.code, codeVerifier };
}

/** Tauscht den Code gegen Tokens (unverändert zum bisherigen Adapter) */
async function exchangeCode(client, code, codeVerifier) {
    const res = await client({
        method: 'post',
        url: `${PF_BASE}/as/token.oauth2`,
        headers: { 'Content-Type': 'application/x-www-form-urlencoded' },
        data: new URLSearchParams({
            grant_type: 'authorization_code',
            redirect_uri: REDIRECT_URI,
            code,
            code_verifier: codeVerifier,
            client_id: CLIENT_ID,
        }).toString(),
    });
    return res.data;
}

module.exports = { polestarLogin, exchangeCode, parseKeycloakPage };
