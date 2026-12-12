export default {
  async fetch(request) {
    const url = new URL(request.url);
    const uuid = url.searchParams.get('uuid') || '';
    if (!uuid) return new Response('cfnew-sub ok');
    const host = url.searchParams.get('host') || 'https://w2.binhuang.ccwu.cc';
    const up = 'https://cfnew.xy.kg/sub?host=' + encodeURIComponent(host) + '&uuid=' + encodeURIComponent(uuid) + '&target=vg';
    const y = await (await fetch(up)).text();
    const idx = y.indexOf('\nproxy-groups:');
    const head = idx >= 0 ? y.slice(0, idx) : y;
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
    const S = '\x20\x20', T = '\x20\x20\x20\x20', U = '\x20\x20\x20\x20\x20\x20';
    const q = s => U + '- ' + JSON.stringify(s);
    const tail = '\nproxy-groups:\n' + S + '- name: "⚡ CF前置"\n' + T + 'type: url-test\n' + T + 'url: "http://www.gstatic.com/generate_204"\n' + T + 'interval: 120\n' + T + 'tolerance: 30\n' + T + 'lazy: false\n' + T + 'proxies:\n' + front.slice(0,60).map(q).join('\n') + '\n' + S + '- name: "🏠 家宽"\n' + T + 'type: fallback\n' + T + 'url: "http://www.gstatic.com/generate_204"\n' + T + 'interval: 300\n' + T + 'lazy: false\n' + T + 'proxies:\n' + home.map(q).join('\n') + '\nrules:\n' + S + '- GEOIP,CN,DIRECT\n' + S + '- MATCH,🏠 家宽\n';
    return new Response(head + tail, {headers: {'content-type': 'text/yaml; charset=utf-8', 'profile-update-interval': '12'}});
  }
};
