/* Intelligent client-side Password Security Analyzer + Privacy-Preserving Breach Check */
(function (global, C) {
  'use strict';

  const COMMON_PASSWORDS = new Set([
    '123456','12345678','123456789','1234567890','password','password1','password123','qwerty','qwerty123',
    'abc123','111111','admin','admin123','letmein','welcome','welcome1','monkey','dragon','master','sunshine',
    'princess','football','baseball','iloveyou','trustno1','passw0rd','p@ssw0rd','p@ssword','123123','654321',
    '000000','666666','888888','qwertyuiop','asdfghjkl','zxcvbnm','zaq12wsx','superman','batman','starwars',
    'linkedin','google','facebook','instagram','keynest','test1234','changeme','default','root','toor','secret',
    'love123','12345','1234567','1q2w3e4r','1qaz2wsx','aa123456','charlie','donald','shadow','michael','jennifer',
    'jordan','joshua','andrew','daniel','jessica','ashley','michelle','freedom','flower','purple','orange'
  ]);

  const hibpPrefixCache = new Map();

  function hasSequence(str) {
    const s = str.toLowerCase();
    const walks = ['0123456789', '9876543210', 'abcdefghijklmnopqrstuvwxyz', 'qwertyuiop', 'asdfghjkl', 'zxcvbnm'];
    for (const w of walks) {
      for (let i = 0; i <= w.length - 4; i++) {
        if (s.includes(w.slice(i, i + 4))) return true;
      }
    }
    return /(.)\1{3,}/.test(s);
  }

  function evaluatePassword(password, context = {}) {
    const pwd = String(password || '');
    const reasons = [];
    if (!pwd) {
      return { score: 0, tier: 'weak', entropy: 0, reasons: ['No password saved'] };
    }

    let pool = 0;
    const hasLower = /[a-z]/.test(pwd);
    const hasUpper = /[A-Z]/.test(pwd);
    const hasDigit = /[0-9]/.test(pwd);
    const hasSymbol = /[^A-Za-z0-9]/.test(pwd);
    if (hasLower) pool += 26;
    if (hasUpper) pool += 26;
    if (hasDigit) pool += 10;
    if (hasSymbol) pool += 32;

    const entropy = pool > 0 ? Math.round(pwd.length * Math.log2(pool)) : 0;
    let score = Math.min(100, Math.round((entropy / 88) * 100));

    if (pwd.length < 8) {
      score = Math.min(score, 22);
      reasons.push('Too short (under 8 characters)');
    } else if (pwd.length < 12) {
      score = Math.min(score, 58);
      reasons.push('Short password (recommend 12+ characters)');
    }
    if (!hasUpper || !hasLower) {
      score -= 10;
      reasons.push('Missing mixed upper/lowercase letters');
    }
    if (!hasDigit) {
      score -= 8;
      reasons.push('No numbers included');
    }
    if (!hasSymbol) {
      score -= 8;
      reasons.push('No special symbols included');
    }
    if (hasSequence(pwd)) {
      score -= 20;
      reasons.push('Contains predictable keyboard or sequential pattern');
    }

    const lower = pwd.toLowerCase();
    if (COMMON_PASSWORDS.has(lower)) {
      score = Math.min(score, 10);
      reasons.push('Matches widely leaked common password');
    }

    const tokens = [context.title, context.username, context.email]
      .filter(Boolean)
      .flatMap((v) => String(v).toLowerCase().split(/[^a-z0-9]+/))
      .filter((t) => t.length >= 4);
    if (tokens.some((t) => lower.includes(t))) {
      score -= 18;
      reasons.push('Contains service name or login identifier');
    }

    score = Math.max(0, Math.min(100, score));
    const tier = score >= 75 ? 'strong' : (score >= 48 ? 'fair' : 'weak');
    return { score, tier, entropy, reasons };
  }

  async function analyzeVault(items, options = {}) {
    const logins = items.filter((x) => x.data?.kind === 'login');
    const hashMap = new Map();
    const results = [];

    for (const item of logins) {
      const pwd = String(item.data.password || '');
      const evalRes = evaluatePassword(pwd, item.data);
      const localCompromised = pwd !== '' && COMMON_PASSWORDS.has(pwd.toLowerCase());
      let pwdHash = '';
      if (pwd) {
        pwdHash = await C.sha256Hex(pwd);
        if (!hashMap.has(pwdHash)) hashMap.set(pwdHash, []);
        hashMap.get(pwdHash).push(item.id);
      }
      const updatedMs = item.data.updated ? new Date(item.data.updated).getTime() : 0;
      const isOld = updatedMs > 0 && (Date.now() - updatedMs > 180 * 864e5);

      results.push({
        id: item.id,
        title: item.data.title || 'Untitled',
        username: item.data.username || item.data.email || '',
        category: item.data.category || 'Personal',
        pwdHash,
        score: evalRes.score,
        tier: evalRes.tier,
        entropy: evalRes.entropy,
        reasons: evalRes.reasons,
        reusedCount: 0,
        compromised: localCompromised,
        breachCount: localCompromised ? 1 : 0,
        isOld
      });
    }

    // Optional privacy-preserving k-anonymity HIBP range lookup (only sends first 5 chars of SHA-1)
    let onlineChecked = false;
    let onlineError = null;
    if (options.checkHibp && logins.length) {
      try {
        const sha1Map = new Map();
        for (const item of logins) {
          const pwd = String(item.data.password || '');
          if (!pwd) continue;
          const sha1 = (await C.sha1Hex(pwd)).toUpperCase();
          sha1Map.set(item.id, sha1);
        }
        const prefixes = Array.from(new Set(Array.from(sha1Map.values()).map((h) => h.slice(0, 5))));
        for (const prefix of prefixes) {
          if (!hibpPrefixCache.has(prefix)) {
            const resp = await fetch(`https://api.pwnedpasswords.com/range/${prefix}`, {
              headers: { 'Add-Padding': 'true' }
            });
            if (!resp.ok) throw new Error(`HTTP ${resp.status}`);
            const text = await resp.text();
            const suffixCounts = new Map();
            for (const line of text.split(/\r?\n/)) {
              const parts = line.split(':');
              if (parts.length === 2) {
                const count = parseInt(parts[1], 10);
                if (count > 0) suffixCounts.set(parts[0].trim().toUpperCase(), count);
              }
            }
            hibpPrefixCache.set(prefix, suffixCounts);
          }
        }
        for (const entry of results) {
          const fullHash = sha1Map.get(entry.id);
          if (!fullHash) continue;
          const map = hibpPrefixCache.get(fullHash.slice(0, 5));
          const count = map?.get(fullHash.slice(5)) || 0;
          if (count > 0) {
            entry.compromised = true;
            entry.breachCount = Math.max(entry.breachCount, count);
            entry.reasons.unshift(`Exposed in ${count.toLocaleString()} public data breach(es)`);
            entry.score = Math.min(entry.score, 15);
            entry.tier = 'weak';
          }
        }
        onlineChecked = true;
      } catch (e) {
        onlineError = 'Offline or blocked by network; local compromised-password check completed.';
      }
    }

    let reusedGroups = 0;
    for (const ids of hashMap.values()) {
      if (ids.length > 1) reusedGroups++;
    }

    let strongCount = 0;
    let fairCount = 0;
    let weakCount = 0;
    let reusedItems = 0;
    let compromisedCount = 0;
    let oldCount = 0;

    for (const r of results) {
      const group = r.pwdHash ? hashMap.get(r.pwdHash) : null;
      r.reusedCount = group && group.length > 1 ? group.length : 0;
      if (r.reusedCount > 1) reusedItems++;
      if (r.compromised) compromisedCount++;
      if (r.isOld) oldCount++;
      if (r.tier === 'strong') strongCount++;
      else if (r.tier === 'fair') fairCount++;
      else weakCount++;
    }

    let overallScore = 100;
    if (logins.length === 0) {
      overallScore = 100;
    } else {
      const avg = results.reduce((acc, r) => acc + r.score, 0) / results.length;
      const penalty = (weakCount * 6) + (reusedGroups * 10) + (compromisedCount * 16) + (oldCount * 2);
      overallScore = Math.max(0, Math.min(100, Math.round(avg - Math.min(55, penalty))));
    }

    const recommendations = [];
    if (compromisedCount > 0) {
      recommendations.push({
        severity: 'critical',
        text: `Change ${compromisedCount} compromised password(s) immediately — they appear in known breach datasets.`
      });
    }
    if (reusedGroups > 0) {
      recommendations.push({
        severity: 'warning',
        text: `Eliminate password reuse across ${reusedItems} account(s) (${reusedGroups} duplicate group(s)).`
      });
    }
    if (weakCount > 0) {
      recommendations.push({
        severity: 'warning',
        text: `Upgrade ${weakCount} weak password(s) to 16+ random characters using the Password Generator.`
      });
    }
    if (oldCount > 0) {
      recommendations.push({
        severity: 'info',
        text: `Review ${oldCount} password(s) that have not been updated in over 6 months.`
      });
    }
    if (recommendations.length === 0 && logins.length > 0) {
      recommendations.push({
        severity: 'good',
        text: 'Excellent vault hygiene! All saved logins use strong, unique passwords.'
      });
    }

    return {
      totalLogins: logins.length,
      overallScore,
      strongCount,
      fairCount,
      weakCount,
      reusedGroups,
      reusedItems,
      compromisedCount,
      oldCount,
      onlineChecked,
      onlineError,
      results,
      recommendations
    };
  }

  global.KeyNestAnalyzer = { evaluatePassword, analyzeVault };
})(window, window.KeyNestCrypto);
