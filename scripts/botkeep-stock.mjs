#!/usr/bin/env node
/**
 * botkeep-stock.mjs
 * 检查 Botkeep「Free 24/7」机位是否有货，输出状态 JSON。
 *
 * 用法: node scripts/botkeep-stock.mjs [上一个状态文件] [输出文件]
 *
 * 环境变量（二选一或同时提供）:
 *   BOTKEEP_COOKIE   = __Host-botkeep_user 的值（或完整 Cookie 串）
 *   BOTKEEP_EMAIL / BOTKEEP_PASSWORD = 账号密码（Cookie 缺失或 401 时自动登录换新）
 *
 * 依赖: Node 18+ (内置 fetch)，无第三方依赖。
 */

import fs from "node:fs";

const API = "https://api.botkeep.cloud";
// Free 24/7 = 不带 hostingMode 的 standard 查询
const QUERY =
  "runtime=nodejs&runtimeVersion=22&memoryLimitMb=512&cpuLimitPercent=50&storageLimitMb=1024";

const prevPath = process.argv[2] || "";
const outPath = process.argv[3] || "botkeep-status.json";

const TZ = "Asia/Shanghai";
const UA =
  "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/131.0.0.0 Safari/537.36";

function fmtLocal(date) {
  try {
    return new Intl.DateTimeFormat("zh-CN", {
      timeZone: TZ,
      year: "numeric",
      month: "2-digit",
      day: "2-digit",
      hour: "2-digit",
      minute: "2-digit",
      second: "2-digit",
      hour12: false,
    })
      .format(date)
      .replace(/\//g, "-");
  } catch {
    return date.toISOString();
  }
}

function readPrev(p) {
  if (!p) return {};
  try {
    return JSON.parse(fs.readFileSync(p, "utf8")) || {};
  } catch {
    return {};
  }
}

function normalizeCookie(raw) {
  const v = (raw || "").trim().replace(/^["']|["']$/g, "");
  if (!v) return "";
  // 已经是完整 Cookie 串（name=value; ...）
  if (v.includes("=")) return v;
  // 只给了值
  return `__Host-botkeep_user=${v}`;
}

function collectCookies(resp) {
  const out = [];
  const h = resp.headers;
  if (typeof h.getSetCookie === "function") {
    out.push(...h.getSetCookie());
  } else {
    const single = h.get("set-cookie");
    if (single) out.push(single);
  }
  return out.map((c) => c.split(";")[0].trim()).filter((c) => c.includes("="));
}

async function login(email, password) {
  if (!email || !password) return "";
  let resp;
  try {
    resp = await fetch(`${API}/api/v1/auth/login`, {
      method: "POST",
      headers: {
        "content-type": "application/json",
        origin: "https://botkeep.cloud",
        referer: "https://botkeep.cloud/app/create",
        accept: "application/json",
        "user-agent": UA,
      },
      body: JSON.stringify({ email, password }),
    });
  } catch {
    return "";
  }
  if (!resp.ok) return "";
  const cookies = collectCookies(resp);
  const userCookie = cookies.find((c) => c.startsWith("__Host-botkeep_user="));
  return userCookie || cookies.join("; ");
}

function probe(cookie) {
  const url = `${API}/api/v1/panel/creation-availability?${QUERY}`;
  return fetch(url, {
    headers: {
      cookie,
      origin: "https://botkeep.cloud",
      referer: "https://botkeep.cloud/app/create",
      accept: "application/json",
      "user-agent": UA,
    },
  });
}

async function check(cookie, email, password) {
  if (!cookie && !(email && password)) {
    return { ok: false, cookieValid: false, error: "未配置 BOTKEEP_COOKIE 或 BOTKEEP_EMAIL/BOTKEEP_PASSWORD" };
  }

  let resp = null;
  if (cookie) {
    try {
      resp = await probe(cookie);
    } catch (e) {
      return { ok: false, cookieValid: null, error: `网络异常: ${e?.message || e}` };
    }
  }

  // Cookie 缺失或失效 → 用邮箱密码自动登录换新
  if ((!resp || resp.status === 401) && email && password) {
    const fresh = await login(email, password);
    if (!fresh) {
      return { ok: false, cookieValid: false, error: "Cookie 失效，且邮箱密码登录失败" };
    }
    try {
      resp = await probe(fresh);
    } catch (e) {
      return { ok: false, cookieValid: null, error: `网络异常: ${e?.message || e}` };
    }
  }

  if (!resp) {
    return { ok: false, cookieValid: false, error: "无可用 Cookie" };
  }
  if (resp.status === 401) {
    return { ok: false, cookieValid: false, error: "Cookie 已失效 (401)，请重新从浏览器复制并更新 Secret" };
  }
  if (!resp.ok) {
    let detail = "";
    try {
      detail = (await resp.text()).slice(0, 200);
    } catch {}
    return { ok: false, cookieValid: null, error: `HTTP ${resp.status} ${detail}` };
  }

  let data;
  try {
    data = await resp.json();
  } catch (e) {
    return { ok: false, cookieValid: null, error: `响应解析失败: ${e?.message || e}` };
  }

  return {
    ok: true,
    cookieValid: true,
    allowed: !!data.allowed,
    message: data.message || "",
    checkedAt: data.checkedAt || null,
    recheckAfterSeconds: data.recheckAfterSeconds || null,
  };
}

function main() {
  return (async () => {
    const prev = readPrev(prevPath);
    const now = new Date();
    const cookie = normalizeCookie(process.env.BOTKEEP_COOKIE);
    const email = (process.env.BOTKEEP_EMAIL || "").trim();
    const password = (process.env.BOTKEEP_PASSWORD || "").trim();
    const r = await check(cookie, email, password);

    const prevAvail = typeof prev.available === "boolean" ? prev.available : null;
    const prevSince = prev.since || null;
    const prevLastAvailableAt = prev.lastAvailableAt || null;
    let history = Array.isArray(prev.history) ? prev.history.slice(-19) : [];
    const firstCheckedAt = prev.firstCheckedAt || now.toISOString();

    const out = {
      updatedAt: now.toISOString(),
      updatedAtLocal: fmtLocal(now),
      checkCount: (Number(prev.checkCount) || 0) + 1,
      firstCheckedAt,
      firstCheckedAtLocal: fmtLocal(new Date(firstCheckedAt)),
      available: false,
      status: "unknown",
      message: "",
      since: null,
      sinceLocal: null,
      durationMinutes: 0,
      cookieValid: true,
      error: null,
      lastAvailableAt: prevLastAvailableAt,
      params: { runtime: "nodejs", runtimeVersion: "22", memoryLimitMb: 512, cpuLimitPercent: 50, storageLimitMb: 1024 },
      history,
    };

    if (!r.ok) {
      out.status = "error";
      out.error = r.error || "未知错误";
      out.cookieValid = r.cookieValid === null ? prev.cookieValid !== false : r.cookieValid;
      out.available = prevAvail === true;
      out.since = prevSince;
      out.sinceLocal = prevSince ? fmtLocal(new Date(prevSince)) : null;
      out.message = r.error || "";
      out.consecutiveErrors = (prev.consecutiveErrors || 0) + 1;
    } else {
      out.available = r.allowed;
      out.status = r.allowed ? "in_stock" : "out_of_stock";
      out.message = r.message || (r.allowed ? "Free 24/7 机位可创建" : "无货");
      out.checkedAt = r.checkedAt || null;
      out.recheckAfterSeconds = r.recheckAfterSeconds || null;
      out.consecutiveErrors = 0;

      if (prevAvail === null || prevAvail !== r.allowed || !prevSince) {
        out.since = now.toISOString();
        out.sinceLocal = fmtLocal(now);
        history = history.concat({
          at: now.toISOString(),
          atLocal: fmtLocal(now),
          available: r.allowed,
          message: out.message,
        });
        out.history = history.slice(-20);
      } else {
        out.since = prevSince;
        out.sinceLocal = fmtLocal(new Date(prevSince));
      }
      out.durationMinutes = Math.max(0, Math.round((now.getTime() - new Date(out.since).getTime()) / 60000));
      if (r.allowed) out.lastAvailableAt = now.toISOString();
    }

    fs.writeFileSync(outPath, JSON.stringify(out, null, 2) + "\n", "utf8");
    console.log(
      `[botkeep-stock] ${out.status} available=${out.available} ${out.message || ""}`
    );
  })();
}

main().catch((e) => {
  console.error("[botkeep-stock] 未捕获异常:", e);
  process.exit(1);
});
