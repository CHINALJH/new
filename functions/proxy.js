// ============================================================
// 完整 proxy.js —— 包含 InfinityFree AES 验证绕过逻辑
// ============================================================

// ---------- AES 解密（兼容 slowAES）----------
const AES = (function () {
  const Sbox = [
    0x63,0x7c,0x77,0x7b,0xf2,0x6b,0x6f,0xc5,0x30,0x01,0x67,0x2b,0xfe,0xd7,0xab,0x76,
    0xca,0x82,0xc9,0x7d,0xfa,0x59,0x47,0xf0,0xad,0xd4,0xa2,0xaf,0x9c,0xa4,0x72,0xc0,
    0xb7,0xfd,0x93,0x26,0x36,0x3f,0xf7,0xcc,0x34,0xa5,0xe5,0xf1,0x71,0xd8,0x31,0x15,
    0x04,0xc7,0x23,0xc3,0x18,0x96,0x05,0x9a,0x07,0x12,0x80,0xe2,0xeb,0x27,0xb2,0x75,
    0x09,0x83,0x2c,0x1a,0x1b,0x6e,0x5a,0xa0,0x52,0x3b,0xd6,0xb3,0x29,0xe3,0x2f,0x84,
    0x53,0xd1,0x00,0xed,0x20,0xfc,0xb1,0x5b,0x6a,0xcb,0xbe,0x39,0x4a,0x4c,0x58,0xcf,
    0xd0,0xef,0xaa,0xfb,0x43,0x4d,0x33,0x85,0x45,0xf9,0x02,0x7f,0x50,0x3c,0x9f,0xa8,
    0x51,0xa3,0x40,0x8f,0x92,0x9d,0x38,0xf5,0xbc,0xb6,0xda,0x21,0x10,0xff,0xf3,0xd2,
    0xcd,0x0c,0x13,0xec,0x5f,0x97,0x44,0x17,0xc4,0xa7,0x7e,0x3d,0x64,0x5d,0x19,0x73,
    0x60,0x81,0x4f,0xdc,0x22,0x2a,0x90,0x88,0x46,0xee,0xb8,0x14,0xde,0x5e,0x0b,0xdb,
    0xe0,0x32,0x3a,0x0a,0x49,0x06,0x24,0x5c,0xc2,0xd3,0xac,0x62,0x91,0x95,0xe4,0x79,
    0xe7,0xc8,0x37,0x6d,0x8d,0xd5,0x4e,0xa9,0x6c,0x56,0xf4,0xea,0x65,0x7a,0xae,0x08,
    0xba,0x78,0x25,0x2e,0x1c,0xa6,0xb4,0xc6,0xe8,0xdd,0x74,0x1f,0x4b,0xbd,0x8b,0x8a,
    0x70,0x3e,0xb5,0x66,0x48,0x03,0xf6,0x0e,0x61,0x35,0x57,0xb9,0x86,0xc1,0x1d,0x9e,
    0xe1,0xf8,0x98,0x11,0x69,0xd9,0x8e,0x94,0x9b,0x1e,0x87,0xe9,0xce,0x55,0x28,0xdf,
    0x8c,0xa1,0x89,0x0d,0xbf,0xe6,0x42,0x68,0x41,0x99,0x2d,0x0f,0xb0,0x54,0xbb,0x16
  ];
  const InvSbox = new Array(256);
  for (let i = 0; i < 256; i++) InvSbox[Sbox[i]] = i;

  function toNumbers(d) {
    const e = [];
    d.replace(/(..)/g, (m) => { e.push(parseInt(m, 16)); });
    return e;
  }
  function toHex(arr) {
    return arr.map(b => (b < 16 ? '0' : '') + b.toString(16)).join('');
  }

  function keyExpansion(key) {
    const Nb = 4, Nk = key.length / 4, Nr = Nk + 6;
    const w = new Array(Nb * (Nr + 1));
    for (let i = 0; i < Nk; i++) {
      w[i] = (key[4*i] << 24) | (key[4*i+1] << 16) | (key[4*i+2] << 8) | key[4*i+3];
    }
    for (let i = Nk; i < Nb * (Nr + 1); i++) {
      let temp = w[i-1];
      if (i % Nk === 0) {
        // RotWord + SubWord + Rcon
        temp = ((temp << 8) | (temp >>> 24)) >>> 0;
        temp = (Sbox[(temp >> 24) & 0xff] << 24) | (Sbox[(temp >> 16) & 0xff] << 16) |
               (Sbox[(temp >> 8) & 0xff] << 8) | Sbox[temp & 0xff];
        temp ^= (Rcon[i / Nk - 1] << 24);
      } else if (Nk > 6 && i % Nk === 4) {
        temp = (Sbox[(temp >> 24) & 0xff] << 24) | (Sbox[(temp >> 16) & 0xff] << 16) |
               (Sbox[(temp >> 8) & 0xff] << 8) | Sbox[temp & 0xff];
      }
      w[i] = w[i - Nk] ^ temp;
    }
    return w;
  }

  function decrypt(ciphertext, mode, key, iv) {
    // 模式 2 对应 CBC；这里只实现 CBC 解密（InfinityFree 使用 mode=2）
    const Nb = 4;
    const Nr = key.length / 4 + 6;
    const w = keyExpansion(key);
    const blockSize = 16;
    let plaintext = [];
    let prev = iv.slice();

    for (let i = 0; i < ciphertext.length; i += blockSize) {
      const block = ciphertext.slice(i, i + blockSize);
      const decrypted = decryptBlock(block, w, Nr);
      for (let j = 0; j < blockSize; j++) {
        plaintext.push(decrypted[j] ^ prev[j]);
      }
      prev = block;
    }
    return plaintext;
  }

  function decryptBlock(block, w, Nr) {
    const state = block.slice();
    // AddRoundKey (last round key)
    addRoundKey(state, w, Nr);
    for (let round = Nr - 1; round >= 1; round--) {
      invShiftRows(state);
      invSubBytes(state);
      addRoundKey(state, w, round);
      invMixColumns(state);
    }
    invShiftRows(state);
    invSubBytes(state);
    addRoundKey(state, w, 0);
    return state;
  }

  function addRoundKey(state, w, round) {
    for (let c = 0; c < 4; c++) {
      const word = w[round * 4 + c];
      state[c * 4] ^= (word >> 24) & 0xff;
      state[c * 4 + 1] ^= (word >> 16) & 0xff;
      state[c * 4 + 2] ^= (word >> 8) & 0xff;
      state[c * 4 + 3] ^= word & 0xff;
    }
  }
  function invSubBytes(state) {
    for (let i = 0; i < 16; i++) state[i] = InvSbox[state[i]];
  }
  function invShiftRows(state) {
    const temp = state.slice();
    state[1] = temp[13]; state[5] = temp[1]; state[9] = temp[5]; state[13] = temp[9];
    state[2] = temp[10]; state[6] = temp[14]; state[10] = temp[2]; state[14] = temp[6];
    state[3] = temp[7]; state[7] = temp[11]; state[11] = temp[15]; state[15] = temp[3];
  }
  function xtime(a) { return ((a << 1) ^ ((a & 0x80) ? 0x1b : 0)) & 0xff; }
  function mul(a, b) {
    let p = 0;
    for (let i = 0; i < 8; i++) {
      if (b & 1) p ^= a;
      const hi = a & 0x80;
      a = (a << 1) & 0xff;
      if (hi) a ^= 0x1b;
      b >>= 1;
    }
    return p;
  }
  function invMixColumns(state) {
    for (let c = 0; c < 4; c++) {
      const s0 = state[c*4], s1 = state[c*4+1], s2 = state[c*4+2], s3 = state[c*4+3];
      state[c*4]   = mul(s0,14) ^ mul(s1,11) ^ mul(s2,13) ^ mul(s3,9);
      state[c*4+1] = mul(s0,9)  ^ mul(s1,14) ^ mul(s2,11) ^ mul(s3,13);
      state[c*4+2] = mul(s0,13) ^ mul(s1,9)  ^ mul(s2,14) ^ mul(s3,11);
      state[c*4+3] = mul(s0,11) ^ mul(s1,13) ^ mul(s2,9)  ^ mul(s3,14);
    }
  }

  return {
    decrypt: decrypt,
    toNumbers: toNumbers,
    toHex: toHex,
  };
})();

// ---------- 解析 InfinityFree 挑战页并计算 __test ----------
function solveInfinityFreeChallenge(html) {
  // 典型挑战页包含：
  // var a=toNumbers("..."),b=toNumbers("..."),c=toNumbers("...");
  // document.cookie="__test="+toHex(slowAES.decrypt(c,2,a,b))+...
  const m = html.match(
    /var\s+a\s*=\s*toNumbers\("([0-9a-fA-F]+)"\)\s*,\s*b\s*=\s*toNumbers\("([0-9a-fA-F]+)"\)\s*,\s*c\s*=\s*toNumbers\("([0-9a-fA-F]+)"\)/
  );
  if (!m) return null;

  const a = AES.toNumbers(m[1]); // key
  const b = AES.toNumbers(m[2]); // IV
  const c = AES.toNumbers(m[3]); // ciphertext

  const decrypted = AES.decrypt(c, 2, a, b);
  const testValue = AES.toHex(decrypted);
  return testValue;
}

// ---------- 主代理逻辑 ----------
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

    // 公共请求头
    const baseHeaders = {
      'User-Agent':
        request.headers.get('User-Agent') ||
        'Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/124.0.0.0 Safari/537.36',
      'Accept':
        'text/html,application/xhtml+xml,application/xml;q=0.9,image/avif,image/webp,*/*;q=0.8',
      'Accept-Language': 'zh-CN,zh;q=0.9,en;q=0.8',
      'Referer': targetUrl.origin + '/',
    };

    // 从浏览器 Cookie 中提取已有的 __test 值
    const incomingCookie = request.headers.get('cookie') || '';
    const existingTestMatch = incomingCookie.match(/(?:^|;\s*)__test=([^;]+)/);
    let testCookie = existingTestMatch ? existingTestMatch[1] : null;

    let upstream;
    let htmlText = '';
    let usedTestCookie = false;

    // 最多尝试 2 次：首次可能返回挑战页，第二次带 __test Cookie 重试
    for (let attempt = 0; attempt < 2; attempt++) {
      const headers = { ...baseHeaders };

      if (testCookie) {
        headers['Cookie'] = `__test=${testCookie}`;
        usedTestCookie = true;
      } else if (incomingCookie) {
        headers['Cookie'] = incomingCookie;
      }

      upstream = await fetch(targetUrl.toString(), {
        method: request.method,
        headers,
        body: (request.method === 'POST' || request.method === 'PUT') ? request.body : null,
        redirect: 'follow',
      });

      const contentType = upstream.headers.get('content-type') || '';

      // 只有 text/html 才可能是挑战页
      if (contentType.includes('text/html')) {
        const text = await upstream.text();

        // 判断是否为 InfinityFree 的 aes.js 挑战页
        const isChallenge =
          text.includes('slowAES.decrypt') &&
          text.includes('/aes.js') &&
          text.includes('__test=');

        if (isChallenge) {
          const solved = solveInfinityFreeChallenge(text);
          if (solved) {
            testCookie = solved;
            continue; // 带着算出的 __test 重新请求
          }
          // 如果算不出来，直接返回挑战页（不应发生）
          return new Response(text, {
            status: upstream.status,
            headers: { 'content-type': 'text/html; charset=utf-8' },
          });
        }

        // 不是挑战页，说明拿到了真实页面
        htmlText = text;

        // 如果真实页面里又设置了新的 __test Cookie，也捕获下来
        const setCookies = typeof upstream.headers.getSetCookie === 'function'
          ? upstream.headers.getSetCookie()
          : [upstream.headers.get('set-cookie')].filter(Boolean);
        for (const sc of setCookies) {
          const m = sc.match(/__test=([^;]+)/);
          if (m) testCookie = m[1];
        }

        break; // 成功拿到页面，跳出循环
      } else {
        // 非 HTML（CSS/JS/图片等），直接返回流
        const headers = new Headers(upstream.headers);
        headers.delete('x-frame-options');
        headers.delete('content-security-policy');
        headers.delete('content-security-policy-report-only');
        headers.delete('cross-origin-opener-policy');
        headers.delete('cross-origin-embedder-policy');
        headers.delete('cross-origin-resource-policy');
        headers.set('access-control-allow-origin', '*');
        return new Response(upstream.body, {
          status: upstream.status,
          statusText: upstream.statusText,
          headers,
        });
      }
    }

    if (!htmlText) {
      return new Response('Failed to bypass InfinityFree challenge.', { status: 502 });
    }

    // ---------- 构造最终响应 ----------
    const headers = new Headers(upstream.headers);

    // 去掉禁止 iframe 嵌入的响应头
    headers.delete('x-frame-options');
    headers.delete('content-security-policy');
    headers.delete('content-security-policy-report-only');
    headers.delete('cross-origin-opener-policy');
    headers.delete('cross-origin-embedder-policy');
    headers.delete('cross-origin-resource-policy');
    headers.set('access-control-allow-origin', '*');

    // 保留并重写 Set-Cookie，去掉 Domain，允许 iframe 使用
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
      if (!/;\s*Secure/i.test(sc)) sc += '; Secure';
      headers.append('set-cookie', sc);
    }

    // 注入 <base> 和链接拦截脚本，保证站内跳转继续走代理
    const baseTag = `<base href="${upstream.url || targetUrl.toString()}">`;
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

    if (/<head[^>]*>/i.test(htmlText)) {
      htmlText = htmlText.replace(/<head[^>]*>/i, (m) => `${m}${baseTag}${injectScript}`);
    } else {
      htmlText = baseTag + injectScript + htmlText;
    }

    headers.delete('content-encoding');
    headers.delete('content-length');
    headers.set('content-type', 'text/html; charset=utf-8');

    return new Response(htmlText, {
      status: upstream.status,
      statusText: upstream.statusText,
      headers,
    });
  } catch (error) {
    return new Response(`Proxy Error: ${error.message}`, { status: 500 });
  }
}
