export default {
  async fetch(request) {
    const url = new URL(request.url);
    const uuid = url.searchParams.get('uuid') || '';
    if (!uuid) return new Response('cfnew-sub ok');
    const host = url.searchParams.get('host') || 'https://w2.binhuang.ccwu.cc';
    const up = 'https://cfnew.xy.kg/sub?host=' + encodeURIComponent(host) + '&uuid=' + encodeURIComponent(uuid) + '&target=vg';
    const y = await (await fetch(up)).text();
    const idx = y.indexOf('\nproxy-groups:');
    let head = idx >= 0 ? y.slice(0, idx) : y;
    head = head.replace(/^mode:.*$/m, 'mode: rule');
    const S = '\x20\x20', T = '\x20\x20\x20\x20', U = '\x20\x20\x20\x20\x20\x20';
    const dns = ['tun:', S+'enable: true', S+'stack: mixed', S+'auto-route: true', S+'auto-detect-interface: true', S+'strict-route: true', S+'dns-hijack:', T+'- any:53', 'dns:', S+'enable: true', S+'listen: 127.0.0.1:1053', S+'ipv6: false', S+'enhanced-mode: fake-ip', S+'fake-ip-range: 198.18.0.1/16', S+'fake-ip-filter:', T+'- "*.lan"', T+'- "+.local"', S+'respect-rules: true', S+'use-hosts: false', S+'use-system-hosts: false', S+'default-nameserver:', T+'- 223.5.5.5', T+'- 1.1.1.1', S+'proxy-server-nameserver:', T+'- https://223.5.5.5/dns-query', T+'- https://1.1.1.1/dns-query', S+'nameserver:', T+'- https://1.1.1.1/dns-query', T+'- https://8.8.8.8/dns-query', T+'- https://9.9.9.9/dns-query', S+'fallback: []', S+'direct-nameserver: []', S+'direct-nameserver-follow-policy: false', 'profile:', S+'store-selected: false', S+'store-fake-ip: false'].join('\n');
    head = head.replace(/\ndns:\n[\s\S]*?\nproxies:/, '\n' + dns + '\nproxies:');
    const front = [], home = [];
    const re = /^\x20\x20- name: "([^"]+)"\n\x20\x20\x20\x20type: (\w+)/gm;
    let m;
    while ((m = re.exec(head))) { if (m[2] === 'openvpn') home.push(m[1]); else front.push(m[1]); }
    const rank = n => { const k = n.match(/-(\d+)$/); return k ? parseInt(k[1]) : 999; };
    const kind = n => n.includes('原生') ? 0 : n.includes('优选域名') ? 1 : n.includes('优选IP') ? 2 : 3;
    front.sort((a, b) => (rank(a) - rank(b)) || (kind(a) - kind(b)));
    const pri = {JP:0,KR:1,SG:2,HK:3,TW:4,TH:5,VN:6,US:7,CA:8,GB:9,DE:10,NL:11,FR:12,BE:13,RO:14,RU:15,BR:16,AU:17};
    const cc = n => { const k = n.match(/([A-Z]{2})-/); return k ? (pri[k[1]] ?? 50) : 50; };
    home.sort((a, b) => cc(a) - cc(b));
    const q = s => U + '- ' + JSON.stringify(s);
    const tail = '\nproxy-groups:\n' + S + '- name: "⚡ CF前置"\n' + T + 'type: url-test\n' + T + 'hidden: false\n' + T + 'url: "http://www.gstatic.com/generate_204"\n' + T + 'interval: 120\n' + T + 'tolerance: 30\n' + T + 'timeout: 3000\n' + T + 'max-failed-times: 3\n' + T + 'lazy: false\n' + T + 'proxies:\n' + front.slice(0,60).map(q).join('\n') + '\n' + S + '- name: "🏠 家宽"\n' + T + 'type: url-test\n' + T + 'hidden: false\n' + T + 'url: "http://www.gstatic.com/generate_204"\n' + T + 'interval: 300\n' + T + 'tolerance: 50\n' + T + 'timeout: 5000\n' + T + 'max-failed-times: 3\n' + T + 'lazy: false\n' + T + 'proxies:\n' + home.map(q).join('\n') + '\n' + S + '- name: "GLOBAL"\n' + T + 'type: select\n' + T + 'hidden: true\n' + T + 'proxies:\n' + U + '- "🏠 家宽"\n' + U + '- "⚡ CF前置"\nrules:\n' + S + '- IP-CIDR,127.0.0.0/8,DIRECT,no-resolve\n' + S + '- IP-CIDR,192.168.0.0/16,DIRECT,no-resolve\n' + S + '- IP-CIDR,10.0.0.0/8,DIRECT,no-resolve\n' + S + '- IP-CIDR,172.16.0.0/12,DIRECT,no-resolve\n' + S + '- MATCH,🏠 家宽\n';
    return new Response(head + tail, {headers: {'content-type': 'text/yaml; charset=utf-8', 'profile-update-interval': '1', 'cache-control': 'no-store'}});
  }
};
