export default {
  async fetch(request, env, ctx) {
    const url = new URL(request.url);
    const uuid = url.searchParams.get('uuid') || '';
    if (!uuid) return new Response('cfnew-sub ok');
    const host = url.searchParams.get('host') || 'https://w2.binhuang.ccwu.cc';
    const w2 = host.replace(/^https?:\/\//, '').replace(/\/$/, '');
    const S = '\x20\x20', T = '\x20\x20\x20\x20', U = '\x20\x20\x20\x20\x20\x20';
    const dns = ['tun:', S+'enable: true', S+'stack: mixed', S+'auto-route: true', S+'auto-detect-interface: true', S+'strict-route: true', S+'dns-hijack:', T+'- any:53', 'dns:', S+'enable: true', S+'listen: 127.0.0.1:1053', S+'ipv6: false', S+'enhanced-mode: fake-ip', S+'fake-ip-range: 198.18.0.1/16', S+'fake-ip-filter:', T+'- "*.lan"', T+'- "+.local"', S+'respect-rules: true', S+'use-hosts: false', S+'use-system-hosts: false', S+'default-nameserver:', T+'- 223.5.5.5', T+'- 1.1.1.1', S+'proxy-server-nameserver:', T+'- https://223.5.5.5/dns-query', T+'- https://1.1.1.1/dns-query', S+'nameserver:', T+'- https://1.1.1.1/dns-query', T+'- https://8.8.8.8/dns-query', T+'- https://9.9.9.9/dns-query', S+'fallback: []', S+'direct-nameserver: []', S+'direct-nameserver-follow-policy: false', 'profile:', S+'store-selected: false', S+'store-fake-ip: false'].join('\n');
    const pri = {JP:0,KR:1,SG:2,HK:3,TW:4,TH:5,VN:6,US:7,CA:8,GB:9,DE:10,NL:11,FR:12,BE:13,RO:14,RU:15,BR:16,AU:17};
    const cc = n => { const k = n.match(/([A-Z]{2})-/); return k ? (pri[k[1]] ?? 50) : 50; };
    const q = s => U + '- ' + JSON.stringify(s);
    const tail = (front, home) => '\nproxy-groups:\n' + S + '- name: "⚡ CF前置"\n' + T + 'type: url-test\n' + T + 'hidden: false\n' + T + 'url: "http://www.gstatic.com/generate_204"\n' + T + 'interval: 120\n' + T + 'tolerance: 30\n' + T + 'timeout: 3000\n' + T + 'max-failed-times: 3\n' + T + 'lazy: false\n' + T + 'proxies:\n' + front.slice(0,80).map(q).join('\n') + '\n' + S + '- name: "🏠 家宽"\n' + T + 'type: url-test\n' + T + 'hidden: false\n' + T + 'url: "http://www.gstatic.com/generate_204"\n' + T + 'interval: 300\n' + T + 'tolerance: 50\n' + T + 'timeout: 5000\n' + T + 'max-failed-times: 3\n' + T + 'lazy: false\n' + T + 'proxies:\n' + home.map(q).join('\n') + '\n' + S + '- name: "GLOBAL"\n' + T + 'type: select\n' + T + 'hidden: true\n' + T + 'proxies:\n' + U + '- "🏠 家宽"\n' + U + '- "⚡ CF前置"\nrules:\n' + S + '- IP-CIDR,127.0.0.0/8,DIRECT,no-resolve\n' + S + '- IP-CIDR,192.168.0.0/16,DIRECT,no-resolve\n' + S + '- IP-CIDR,10.0.0.0/8,DIRECT,no-resolve\n' + S + '- IP-CIDR,172.16.0.0/12,DIRECT,no-resolve\n' + S + '- MATCH,🏠 家宽\n';
    const out = body => new Response(body, {headers: {'content-type': 'text/yaml; charset=utf-8', 'profile-update-interval': '1', 'cache-control': 'no-store'}});
    const transform = y => {
      if (!y || !y.includes('proxy-groups:')) return null;
      const idx = y.indexOf('\nproxy-groups:');
      let head = y.slice(0, idx).replace(/^mode:.*$/m, 'mode: rule');
      head = head.replace(/\ndns:\n[\s\S]*?\nproxies:/, '\n' + dns + '\nproxies:');
      const front = [], home = [];
      const re = /^\x20\x20- name: "([^"]+)"\n\x20\x20\x20\x20type: (\w+)/gm;
      let m;
      while ((m = re.exec(head))) { if (m[2] === 'openvpn') home.push(m[1]); else front.push(m[1]); }
      if (!front.length || !home.length) return null;
      const rank = n => { const k = n.match(/-(\d+)$/); return k ? parseInt(k[1]) : 999; };
      const kind = n => n.includes('原生') ? 0 : n.includes('优选域名') ? 1 : n.includes('优选IP') ? 2 : 3;
      front.sort((a, b) => (rank(a) - rank(b)) || (kind(a) - kind(b)));
      home.sort((a, b) => cc(a) - cc(b));
      return head + tail(front, home);
    };
    const up = 'https://cfnew.xy.kg/sub?host=' + encodeURIComponent(host) + '&uuid=' + encodeURIComponent(uuid) + '&target=vg';
    try {
      const r = await fetch(up);
      const y = await r.text();
      const body = transform(y);
      if (body) { ctx.waitUntil(caches.default.put(up, new Response(y, {headers: {'cache-control': 'max-age=86400'}}))); return out(body); }
    } catch (e) {}
    try {
      const hit = await caches.default.match(up);
      if (hit) { const body = transform(await hit.text()); if (body) return out(body); }
    } catch (e) {}
    const domains = [w2, 'cf.090227.xyz', 'cdn.090227.xyz', 'www.visa.com.tw', 'www.visa.com.sg', 'cloudflare.182682.xyz', 'cf.877774.xyz', 'www.shopify.com', 'speed.cloudflare.com', 'www.cloudflare.com', 'cdnjs.cloudflare.com', 'cdn.shopify.com'];
    const front = [], proxies = [];
    domains.forEach((d, i) => {
      const n = '优选域名-' + String(i + 1).padStart(2, '0');
      front.push(n);
      proxies.push(['- name: ' + JSON.stringify(n), S+'type: vless', S+'server: ' + d, S+'port: 443', S+'uuid: ' + uuid, S+'tls: true', S+'servername: ' + w2, S+'alpn: [h2]', S+'client-fingerprint: chrome', S+'ech-opts:', T+'enable: true', T+'query-server-name: cloudflare-ech.com', S+'network: ws', S+'ws-opts:', T+'path: "/?ed=2048"', T+'headers:', U+'Host: ' + w2].join('\n'));
      const tn = n + '-T';
      front.push(tn);
      proxies.push(['- name: ' + JSON.stringify(tn), S+'type: trojan', S+'server: ' + d, S+'port: 443', S+'password: ' + uuid, S+'sni: ' + w2, S+'alpn: [h2]', S+'client-fingerprint: chrome', S+'ech-opts:', T+'enable: true', T+'query-server-name: cloudflare-ech.com', S+'network: ws', S+'ws-opts:', T+'path: "/?ed=2048"', T+'headers:', U+'Host: ' + w2].join('\n'));
    });
    const home = [];
    try {
      const csv = await (await fetch('https://www.vpngate.net/api/iphone/')).text();
      const rows = [];
      for (const line of csv.split('\n')) {
        if (!line || line[0] === '*' || line[0] === '#') continue;
        const f = line.split(',');
        if (f.length < 15) continue;
        let cfg = '';
        try { cfg = atob(f[f.length - 1].trim()); } catch (e) { continue; }
        const remote = cfg.match(/^remote\s+(\S+)\s+(\d+)/m);
        const proto = cfg.match(/^proto\s+(\S+)/m);
        if (!remote || !proto || !proto[1].startsWith('tcp')) continue;
        const get = tag => { const k = cfg.match(new RegExp('<' + tag + '>([\\s\\S]*?)</' + tag + '>')); return k ? k[1].trim() : ''; };
        const ca = get('ca'), cert = get('cert'), key = get('key');
        if (!ca || !cert || !key) continue;
        rows.push({cc: f[6], ip: remote[1], port: remote[2], ping: parseInt(f[3]) || 9999, auth: (cfg.match(/^auth\s+(\S+)/m) || [])[1] || 'SHA1', cipher: (cfg.match(/^cipher\s+(\S+)/m) || [])[1] || 'AES-128-CBC', ca, cert, key});
      }
      rows.sort((a, b) => ((pri[a.cc] ?? 50) - (pri[b.cc] ?? 50)) || (a.ping - b.ping));
      const cnt = {};
      for (const r of rows.slice(0, 68)) {
        cnt[r.cc] = (cnt[r.cc] || 0) + 1;
        const name = '🏠 ' + r.cc + '-家宽-' + String(cnt[r.cc]).padStart(2, '0');
        home.push(name);
        const block = (tag, v) => S + tag + ': |\n' + v.split('\n').map(l => T + l.trim()).join('\n');
        proxies.push(['- name: ' + JSON.stringify(name), S+'type: openvpn', S+'server: ' + r.ip, S+'port: ' + r.port, S+'username: vpn', S+'password: vpn', S+'udp: false', S+'auth: ' + r.auth, S+'cipher: ' + r.cipher, S+'comp-lzo: no', S+'remote-dns-resolve: true', S+'dns: [8.8.8.8]', S+'dialer-proxy: "⚡ CF前置"', block('ca', r.ca), block('cert', r.cert), block('key', r.key)].join('\n'));
      }
    } catch (e) {}
    const head = ['port: 7890', 'allow-lan: true', 'mode: rule', 'log-level: info', 'ipv6: false', 'unified-delay: true', 'tcp-concurrent: true', dns, 'proxies:'].join('\n');
    return out(head + '\n' + proxies.join('\n') + tail(front, home));
  }
};
