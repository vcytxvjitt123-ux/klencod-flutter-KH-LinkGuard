/**
 * KH LinkGuard - Cloudflare Worker backend
 * Keeps the VirusTotal API key on the server, never inside the Flutter app.
 * Required Worker secret: VT_API_KEY
 */

const VT_API_BASE = 'https://www.virustotal.com/api/v3';

const CORS_HEADERS = {
  'Access-Control-Allow-Origin': '*',
  'Access-Control-Allow-Methods': 'GET, POST, OPTIONS',
  'Access-Control-Allow-Headers': 'Content-Type',
  'Access-Control-Max-Age': '86400',
};

function json(data, status = 200) {
  return new Response(JSON.stringify(data), {
    status,
    headers: {
      ...CORS_HEADERS,
      'Content-Type': 'application/json; charset=utf-8',
      'Cache-Control': 'no-store',
    },
  });
}

function errorMessage(status, upstreamMessage = '') {
  if (status === 429) {
    return 'تم بلوغ حد طلبات VirusTotal مؤقتاً. انتظر قليلاً ثم أعد المحاولة.';
  }
  if (status === 401 || status === 403) {
    return 'مفتاح VirusTotal غير صحيح أو لا يملك صلاحية استخدام هذا الطلب.';
  }
  if (status === 400) {
    return 'رفض VirusTotal الرابط أو صيغة الطلب.';
  }
  return upstreamMessage || 'تعذر إكمال الطلب إلى VirusTotal.';
}

function isPrivateOrLocalHost(hostname) {
  const host = hostname.toLowerCase().replace(/^\[|\]$/g, '');

  if (
    host === 'localhost' ||
    host.endsWith('.localhost') ||
    host.endsWith('.local') ||
    host.endsWith('.internal') ||
    host.endsWith('.test')
  ) {
    return true;
  }

  // Reject common non-public IPv4 ranges.
  if (/^\d{1,3}(\.\d{1,3}){3}$/.test(host)) {
    const p = host.split('.').map(Number);
    if (p.some((n) => n < 0 || n > 255)) return true;
    const [a, b] = p;
    return (
      a === 0 ||
      a === 10 ||
      a === 127 ||
      (a === 169 && b === 254) ||
      (a === 172 && b >= 16 && b <= 31) ||
      (a === 192 && b === 168) ||
      (a === 100 && b >= 64 && b <= 127) ||
      a >= 224
    );
  }

  // Reject loopback, link-local and unique-local IPv6 ranges.
  if (host.includes(':')) {
    return (
      host === '::1' ||
      host === '::' ||
      host.startsWith('fc') ||
      host.startsWith('fd') ||
      host.startsWith('fe80')
    );
  }

  return false;
}

function validatePublicUrl(input) {
  if (typeof input !== 'string' || input.trim().length === 0) {
    throw new Error('اكتب الرابط أولاً.');
  }
  if (input.length > 2048) {
    throw new Error('الرابط طويل جداً.');
  }

  let parsed;
  try {
    parsed = new URL(input.trim());
  } catch (_) {
    throw new Error('صيغة الرابط غير صحيحة.');
  }

  if (parsed.protocol !== 'http:' && parsed.protocol !== 'https:') {
    throw new Error('المسموح روابط تبدأ بـ http أو https فقط.');
  }
  if (!parsed.hostname || parsed.username || parsed.password) {
    throw new Error('الرابط غير صالح.');
  }
  if (isPrivateOrLocalHost(parsed.hostname)) {
    throw new Error('لا يمكن فحص عنوان محلي أو خاص. استخدم رابطاً عاماً على الإنترنت.');
  }

  return parsed.href;
}

async function readVirusTotalJson(response) {
  const payload = await response.json().catch(() => ({}));
  if (!response.ok) {
    const upstreamMessage = payload?.error?.message || '';
    return {
      ok: false,
      response: json(
        { ok: false, error: errorMessage(response.status, upstreamMessage) },
        response.status === 429 ? 429 : 502,
      ),
    };
  }
  return { ok: true, payload };
}

export default {
  async fetch(request, env) {
    const requestUrl = new URL(request.url);

    if (request.method === 'OPTIONS') {
      return new Response(null, { status: 204, headers: CORS_HEADERS });
    }

    if (request.method === 'GET' && requestUrl.pathname === '/health') {
      return json({ ok: true, service: 'KH LinkGuard API' });
    }

    if (!env.VT_API_KEY) {
      return json(
        { ok: false, error: 'لم يتم إعداد السر VT_API_KEY في إعدادات الخادم.' },
        500,
      );
    }

    // Submit a URL for a real VirusTotal analysis.
    if (request.method === 'POST' && requestUrl.pathname === '/api/scan') {
      let body;
      try {
        const rawBody = await request.text();
        if (rawBody.length > 8192) {
          return json({ ok: false, error: 'حجم الطلب أكبر من المسموح.' }, 413);
        }
        body = JSON.parse(rawBody);
      } catch (_) {
        return json({ ok: false, error: 'بيانات الطلب ليست JSON صحيحة.' }, 400);
      }

      let safeUrl;
      try {
        safeUrl = validatePublicUrl(body.url);
      } catch (error) {
        return json({ ok: false, error: error.message || 'الرابط غير صالح.' }, 400);
      }

      const form = new URLSearchParams();
      form.set('url', safeUrl);

      let vtResponse;
      try {
        vtResponse = await fetch(`${VT_API_BASE}/urls`, {
          method: 'POST',
          headers: {
            'x-apikey': env.VT_API_KEY,
            'accept': 'application/json',
            'content-type': 'application/x-www-form-urlencoded',
          },
          body: form.toString(),
        });
      } catch (_) {
        return json({ ok: false, error: 'تعذر الاتصال بخدمة VirusTotal.' }, 502);
      }

      const result = await readVirusTotalJson(vtResponse);
      if (!result.ok) return result.response;

      const analysisId = result.payload?.data?.id;
      if (!analysisId) {
        return json({ ok: false, error: 'لم يُرجع VirusTotal معرّف التحليل.' }, 502);
      }

      return json({ ok: true, analysisId, status: 'queued' }, 200);
    }

    // Read the status/results of an analysis returned by /api/scan.
    if (request.method === 'GET' && requestUrl.pathname === '/api/analysis') {
      const analysisId = requestUrl.searchParams.get('analysisId') || '';
      if (!/^[A-Za-z0-9_-]{8,300}$/.test(analysisId)) {
        return json({ ok: false, error: 'معرّف التحليل غير صالح.' }, 400);
      }

      let vtResponse;
      try {
        vtResponse = await fetch(
          `${VT_API_BASE}/analyses/${encodeURIComponent(analysisId)}`,
          {
            method: 'GET',
            headers: {
              'x-apikey': env.VT_API_KEY,
              'accept': 'application/json',
            },
          },
        );
      } catch (_) {
        return json({ ok: false, error: 'تعذر الاتصال بخدمة VirusTotal.' }, 502);
      }

      const result = await readVirusTotalJson(vtResponse);
      if (!result.ok) return result.response;

      const attributes = result.payload?.data?.attributes || {};
      const rawStats = attributes.stats || {};
      const rawResults = attributes.results || {};
      const detections = Object.entries(rawResults)
        .filter(([, item]) => item && (item.category === 'malicious' || item.category === 'suspicious'))
        .slice(0, 15)
        .map(([engine, item]) => ({
          engine,
          category: item.category || 'unknown',
          result: item.result || '',
        }));

      const stats = {
        malicious: Number(rawStats.malicious || 0),
        suspicious: Number(rawStats.suspicious || 0),
        harmless: Number(rawStats.harmless || 0),
        undetected: Number(rawStats.undetected || 0),
        timeout: Number(rawStats.timeout || 0),
        failure: Number(rawStats.failure || 0),
      };

      return json({
        ok: true,
        analysisId,
        status: attributes.status || 'queued',
        stats,
        detections,
        date: attributes.date || null,
      });
    }

    return json({ ok: false, error: 'المسار المطلوب غير موجود.' }, 404);
  },
};
