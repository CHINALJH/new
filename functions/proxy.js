export async function onRequest(context) {
  const { request } = context;

  try {
    const requestUrl = new URL(request.url);
    const targetUrlParam = requestUrl.searchParams.get('url');

    if (!targetUrlParam) {
      return new Response("Query parameter 'url' is missing.", { status: 400 });
    }

    let targetUrl;
    try {
      targetUrl = new URL(targetUrlParam);
      if (!['http:', 'https:'].includes(targetUrl.protocol)) {
        return new Response('Only http/https URLs are supported.', { status: 400 });
      }
    } catch {
      return new Response('Invalid url parameter.', { status: 400 });
    }

    // 1. 转发浏览器 Cookie，并注入 __test=1 绕过 InfinityFree 的 Cookie 检查
    const incomingCookie = request.headers.get('cookie') || '';
    let cookieHeader = incomingCookie;
    if (!/(?:^|;\s*)__test=/.test(cookieHeader)) {
      cookieHeader = cookieHeader ? `${cookieHeader}; __test=1` : '__test=1';
    }

    const upstream = await fetch(targetUrl.toString(), {
      method: request.method,
      headers: {
        'User-Agent':
          request.headers.get('User-Agent') ||
          'Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/124.0.0.0 Safari/537.36',
        'Accept':
          request.headers.get('Accept') ||
          'text/html,application/xhtml+xml,application/xml;q=0.9,image/avif,image/webp,*/*;q=0.8',
        'Accept-Language': 'zh-CN,zh;q=0.9,en;q=0.8',
        'Cookie': cookieHeader,
        'Referer': targetUrl.origin + '/',
      },
      body: (request.method === 'POST' || request.method === 'PUT') ? request.body : null,
      redirect: 'follow',
    });

    const headers = new Headers(upstream.headers);

    // 2. 去掉禁止 iframe 嵌入的响应头
    headers.delete('x-frame-options');
    headers.delete('content-security-policy');
    headers.delete('content-security-policy-report-only');
    headers.delete('cross-origin-opener-policy');
    headers.delete('cross-origin-embedder-policy');
    headers.delete('cross-origin-resource-policy');
    headers.set('access-control-allow-origin', '*');

    // 3. 保留并重写 Set-Cookie，去掉 Domain 限制并允许 iframe 使用
    const setCookies = typeof upstream.headers.getSetCookie === 'function'
      ? upstream.headers.getSetCookie()
      : [upstream.headers.get('set-cookie')].filter(Boolean);
    headers.delete('set-cookie');
    for (let sc of setCookies) {
      sc = sc.replace(/;\s*Domain=[^;]+/gi, '');
      if (/;\s*SameSite=/i.test(sc)) {
        sc = sc.replace(/;\s*SameSite=[^;]+/gi, '; SameSite=None');
      } else {
        sc += '; SameSite=None';
      }
      if (!/;\s*Secure/i.test(sc)) {
        sc += '; Secure';
      }
      headers.append('set-cookie', sc);
    }

    const contentType = headers.get('content-type') || '';

    if (contentType.includes('text/html')) {
      let html = await upstream.text();
      const finalUrl = upstream.url || targetUrl.toString();
      const baseTag = `<base href="${finalUrl}">`;

      // 注入链接/表单拦截脚本，让站内跳转继续走代理
      const eoToken = requestUrl.searchParams.get('eo_token') || '';
      const eoTime = requestUrl.searchParams.get('eo_time') || '';
      const injectScript = `
<script>
(function(){
  var proxyOrigin = ${JSON.stringify(requestUrl.origin)};
  var eoToken = ${JSON.stringify(eoToken)};
  var eoTime = ${JSON.stringify(eoTime)};
  var targetOrigin = ${JSON.stringify(targetUrl.origin)};
  function toProxy(u) {
    try {
      var abs = new URL(u, document.baseURI);
      if (abs.origin === targetOrigin) {
        var q = 'url=' + encodeURIComponent(abs.href);
        if (eoToken) q += '&eo_token=' + encodeURIComponent(eoToken) + '&eo_time=' + encodeURIComponent(eoTime);
        return proxyOrigin + '/proxy?' + q;
      }
    } catch(e) {}
    return u;
  }
  document.addEventListener('click', function(e) {
    var a = e.target && e.target.closest ? e.target.closest('a') : null;
    if (!a || !a.getAttribute('href')) return;
    var href = a.getAttribute('href');
    if (/^(javascript:|#|mailto:|tel:)/i.test(href)) return;
    var newHref = toProxy(href);
    if (newHref !== href) {
      e.preventDefault();
      if (a.target && a.target !== '_self') window.open(newHref, a.target);
      else location.href = newHref;
    }
  }, true);
  document.addEventListener('submit', function(e) {
    var form = e.target;
    if (!form || form.tagName !== 'FORM') return;
    var action = form.getAttribute('action') || location.href;
    var newAction = toProxy(action);
    if (newAction !== action) form.setAttribute('action', newAction);
  }, true);
})();
</script>`;

      if (/<head[^>]*>/i.test(html)) {
        html = html.replace(/<head[^>]*>/i, (m) => `${m}${baseTag}${injectScript}`);
      } else {
        html = baseTag + injectScript + html;
      }

      headers.delete('content-encoding');
      headers.delete('content-length');
      headers.set('content-type', 'text/html; charset=utf-8');

      return new Response(html, {
        status: upstream.status,
        statusText: upstream.statusText,
        headers,
      });
    }

    return new Response(upstream.body, {
      status: upstream.status,
      statusText: upstream.statusText,
      headers,
    });
  } catch (error) {
    return new Response(`Proxy Error: ${error.message}`, { status: 500 });
  }
}
