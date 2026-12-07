/**
 * WebCast Launcher — Optional Zero-Cost Ad-Shield Proxy (Cloudflare Workers)
 * -------------------------------------------------------------------------
 * Deploy free on Cloudflare Workers (100,000 requests/day free tier):
 *   1. Go to https://dash.cloudflare.com -> Workers & Pages -> Create Worker
 *   2. Paste this entire file and click "Deploy"
 *   3. Copy your *.workers.dev URL into WebCast Launcher -> Ad-Block Shield -> Custom Worker
 *
 * What it does:
 *   - Blocks requests to common ad, tracker, and popunder networks
 *   - Strips inline ad/popup handlers, window.open() hijacks, and meta-refresh redirects
 *   - Removes X-Frame-Options / restrictive frame-ancestors so previews load smoothly
 *   - Optionally works in ?mode=reader to strip ALL scripts for ultra-safe article viewing
 *
 * Security notes:
 *   - Blocks private/LAN IP ranges (SSRF protection)
 *   - Never use any proxy (even your own) for banking, passwords, or sensitive logged-in sites
 */

const BLOCKED_HOSTS = [
  'doubleclick.net', 'googlesyndication.com', 'googleadservices.com',
  'google-analytics.com', 'googletagmanager.com', 'googletagservices.com',
  'adservice.google.com', 'pagead2.googlesyndication.com',
  'facebook.net', 'connect.facebook.net', 'scorecardresearch.com',
  'taboola.com', 'outbrain.com', 'mgid.com', 'revcontent.com', 'zergnet.com',
  'criteo.com', 'criteo.net', 'pubmatic.com', 'rubiconproject.com',
  'openx.net', 'appnexus.com', 'adnxs.com', 'casalemedia.com',
  'amazon-adsystem.com', 'moatads.com', 'adsrvr.org', 'quantserve.com',
  'popads.net', 'popcash.net', 'propellerads.com', 'exoclick.com',
  'exosrv.com', 'juicyads.com', 'adsterra.com', 'highperformanceformat.com',
  'hilltopads.net', 'monetag.com', 'clickadu.com', 'admaven.com',
  'trafficjunky.net', 'trafficstars.com', 'richads.com', 'pushground.com',
  'hotjar.com', 'fullstory.com', 'mixpanel.com', 'segment.io', 'sentry.io'
];

const AD_SELECTORS = [
  'script[src]',
  'iframe[src]',
  'ins.adsbygoogle',
  '[id*="google_ads"]',
  '[class*="adsbygoogle"]',
  '[class*="ad-banner"]',
  '[class*="ad-container"]',
  '[class*="sponsored-"]',
  '[data-ad-slot]',
  '[data-ad-client]',
  'meta[http-equiv="refresh"]'
];

const POPUP_SHIELD_SCRIPT = `
<script data-webcast-shield="1">
(function(){
  try {
    // Neutralize popups & popunders inside the TV/preview page
    window.open = function(){ console.info('[WebCast Shield] Blocked popup'); return null; };
    window.alert = function(){};
    window.confirm = function(){ return false; };
    window.prompt = function(){ return null; };
    Object.defineProperty(document, 'domain', { get: function(){ return location.hostname; }, set: function(){} });
    // Prevent new-tab hijack links
    document.addEventListener('click', function(e){
      var a = e.target && e.target.closest ? e.target.closest('a[href]') : null;
      if (!a) return;
      if (a.target === '_blank') a.target = '_self';
      var href = (a.getAttribute('href') || '').trim().toLowerCase();
      if (href.startsWith('javascript:') || href.startsWith('data:')) {
        e.preventDefault();
        e.stopPropagation();
      }
    }, true);
  } catch (err) {}
})();
</script>
<style data-webcast-shield="1">
  ins.adsbygoogle, .adsbygoogle, [id^="google_ads_"], [id*="taboola"], [id*="outbrain"],
  [class*="cookie-banner"], [class*="ad-overlay"], [class*="popup-overlay"] {
    display: none !important;
    visibility: hidden !important;
    pointer-events: none !important;
  }
</style>`;

function isPrivateOrLocalHost(hostname) {
  const h = hostname.toLowerCase();
  if (h === 'localhost' || h.endsWith('.local') || h.endsWith('.internal')) return true;
  if (/^(127\.|10\.|192\.168\.|169\.254\.|0\.)/.test(h)) return true;
  if (/^172\.(1[6-9]|2\d|3[01])\./.test(h)) return true;
  if (h === '::1' || h.startsWith('[::1]') || h.startsWith('fc') || h.startsWith('fd')) return true;
  return false;
}

function isBlockedHost(urlStr) {
  try {
    const h = new URL(urlStr).hostname.toLowerCase();
    return BLOCKED_HOSTS.some((bad) => h === bad || h.endsWith('.' + bad));
  } catch {
    return false;
  }
}

function corsHeaders(origin) {
  return {
    'Access-Control-Allow-Origin': origin || '*',
    'Access-Control-Allow-Methods': 'GET, HEAD, OPTIONS',
    'Access-Control-Allow-Headers': 'Content-Type',
    'X-WebCast-Shield': 'active'
  };
}

export default {
  async fetch(request) {
    const reqUrl = new URL(request.url);
    const origin = request.headers.get('Origin') || '*';

    if (request.method === 'OPTIONS') {
      return new Response(null, { status: 204, headers: corsHeaders(origin) });
    }

    if (reqUrl.pathname === '/health') {
      return new Response(JSON.stringify({ ok: true, service: 'webcast-ad-shield', version: 2 }), {
        headers: { 'Content-Type': 'application/json', ...corsHeaders(origin) }
      });
    }

    const targetParam = reqUrl.searchParams.get('url');
    const mode = reqUrl.searchParams.get('mode') || 'clean'; // 'clean' | 'noscript'

    if (!targetParam) {
      return new Response(
        'WebCast Ad-Shield Worker is running. Pass ?url=https://example.com (&mode=noscript for script-free).',
        { status: 200, headers: { 'Content-Type': 'text/plain; charset=utf-8', ...corsHeaders(origin) } }
      );
    }

    let target;
    try {
      target = new URL(targetParam);
    } catch {
      return new Response('Invalid target URL.', { status: 400, headers: corsHeaders(origin) });
    }

    if (!/^https?:$/.test(target.protocol)) {
      return new Response('Only http:// and https:// URLs are permitted.', { status: 403, headers: corsHeaders(origin) });
    }

    if (isPrivateOrLocalHost(target.hostname)) {
      return new Response('Private/local network addresses are blocked.', { status: 403, headers: corsHeaders(origin) });
    }

    if (isBlockedHost(target.href)) {
      return new Response('Blocked by WebCast Ad-Shield host list.', { status: 403, headers: corsHeaders(origin) });
    }

    try {
      const upstream = await fetch(target.href, {
        method: 'GET',
        redirect: 'follow',
        headers: {
          'User-Agent': 'Mozilla/5.0 (X11; Linux x86_64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/128.0.0.0 Safari/537.36',
          'Accept': 'text/html,application/xhtml+xml,application/xml;q=0.9,*/*;q=0.8',
          'Accept-Language': 'en-US,en;q=0.9'
        }
      });

      const finalUrl = upstream.url || target.href;
      const contentType = upstream.headers.get('content-type') || '';
      const outHeaders = new Headers(upstream.headers);

      // Strip headers that block embedding inside WebCast preview / iframe receiver
      outHeaders.delete('x-frame-options');
      outHeaders.delete('content-security-policy');
      outHeaders.delete('content-security-policy-report-only');
      outHeaders.delete('set-cookie');
      outHeaders.delete('strict-transport-security');
      outHeaders.set('Referrer-Policy', 'no-referrer');
      outHeaders.set('X-WebCast-Shield', mode);
      Object.entries(corsHeaders(origin)).forEach(([k, v]) => outHeaders.set(k, v));

      if (!contentType.includes('text/html')) {
        return new Response(upstream.body, { status: upstream.status, headers: outHeaders });
      }

      const baseOrigin = new URL(finalUrl).origin;
      const safeBaseHref = finalUrl.replace(/"/g, '&quot;');

      let rewriter = new HTMLRewriter()
        .on('head', {
          element(el) {
            el.prepend(`<base href="${safeBaseHref}" target="_self">`, { html: true });
            if (mode !== 'noscript') {
              el.prepend(POPUP_SHIELD_SCRIPT, { html: true });
            }
          }
        })
        .on('base', {
          element(el) { el.remove(); }
        })
        .on('meta[http-equiv="refresh"]', {
          element(el) { el.remove(); }
        })
        .on('meta[http-equiv="Content-Security-Policy"]', {
          element(el) { el.remove(); }
        })
        .on('script', {
          element(el) {
            if (el.getAttribute('data-webcast-shield') === '1') return;
            if (mode === 'noscript') { el.remove(); return; }
            const src = el.getAttribute('src');
            if (src) {
              try {
                const abs = new URL(src, baseOrigin).href;
                if (isBlockedHost(abs) || /\/(ads|adserver|popunder|popads|advert)\b/i.test(abs)) {
                  el.remove();
                }
              } catch {}
            }
          }
        })
        .on('iframe', {
          element(el) {
            const src = el.getAttribute('src') || '';
            try {
              const abs = new URL(src, baseOrigin).href;
              if (isBlockedHost(abs) || /doubleclick|googlesyndication|adnxs|exoclick|popads/i.test(abs)) {
                el.remove();
                return;
              }
            } catch {}
            el.setAttribute('sandbox', 'allow-scripts allow-same-origin allow-forms allow-presentation');
          }
        })
        .on('a[target="_blank"]', {
          element(el) { el.setAttribute('target', '_self'); }
        })
        .on('ins.adsbygoogle, [data-ad-slot], [data-ad-client], [id*="google_ads"]', {
          element(el) { el.remove(); }
        });

      if (mode === 'noscript') {
        outHeaders.set('Content-Security-Policy', "script-src 'none'; object-src 'none'; base-uri *;");
      }

      return rewriter.transform(new Response(upstream.body, { status: upstream.status, headers: outHeaders }));
    } catch (err) {
      return new Response(`Proxy fetch failed: ${err.message}`, {
        status: 502,
        headers: { 'Content-Type': 'text/plain; charset=utf-8', ...corsHeaders(origin) }
      });
    }
  }
};
