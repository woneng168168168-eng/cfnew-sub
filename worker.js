export default {
  async fetch(request) {
    const url = new URL(request.url);
    const uuid = url.searchParams.get('uuid') || '';
    if (!uuid) return new Response('cfnew-sub ok');
    const host = url.searchParams.get('host') || 'https://w2.binhuang.ccwu.cc';
    const up = 'https://cfnew.xy.kg/sub?host=' + encodeURIComponent(host) + '&uuid=' + encodeURIComponent(uuid) + '&target=vg';
    let y = await (await fetch(up)).text();
    y = y.replace(/^ {4}ech-opts:\n(?: {6}.*\n)+/gm, '');
    const idx = y.indexOf('\nproxy-groups:');
    const head = idx >= 0 ? y.slice(0, idx) : y;
    const front = [], home = [];
    const re = /^  - name: "([^"]+)"\n    type: (\w+)/gm;
    let m;
    while ((m = re.exec(head))) { if (m[2] === 'openvpn') home.push(m[1]); else front.push(m[1]); }
    const fp = n => n.includes('原生') ? 0 : n.includes('优选域名') ? 1 : 2;
    front.sort((a, b) => fp(a) - fp(b));
    const pri = {JP:0,KR:1,SG:2,HK:3,TW:4,US:5,CA:6,GB:7,DE:8,NL:9,FR:10,AU:11};
    home.sort((a, b) => (pri[a.slice(0,2)] ?? 50) - (pri[b.slice(0,2)] ?? 50));
    const q = s => '      - ' + JSON.stringify(s);
    const tail = '\nproxy-groups:\n  - name: "⚡ CF前置"\n    type: select\n    proxies:\n' + front.slice(0,20).map(q).join('\n') + '\n  - name: "🏠 家宽"\n    type: fallback\n    url: "http://www.gstatic.com/generate_204"\n    interval: 600\n    lazy: false\n    proxies:\n' + home.slice(0,24).map(q).join('\n') + '\nrules:\n  - GEOIP,CN,DIRECT\n  - MATCH,🏠 家宽\n';
    return new Response(head + tail, {headers: {'content-type': 'text/yaml; charset=utf-8', 'profile-update-interval': '12'}});
  }
};
