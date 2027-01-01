"use strict";
(function () {
  // Every string below may come from a scanned site. It is only ever added to
  // the page as text, never as markup.
  var root = document.documentElement;
  root.classList.add("js");
  var SEV = ["critical", "high", "medium", "low", "info"], NONE = 32; // NONE marks a URL without findings
  var number = new Intl.NumberFormat("en-US");
  function $(id) { return document.getElementById(id); }
  function el(tag, cls) {
    var e = document.createElement(tag);
    if (cls) e.className = cls;
    for (var i = 2; i < arguments.length; i++) {
      var c = arguments[i];
      if (c !== null && c !== undefined && c !== "") e.append(c);
    }
    return e;
  }
  function button(cls, text, click) {
    var b = el("button", cls, text);
    b.type = "button";
    b.addEventListener("click", click);
    return b;
  }
  function label(s) {
    if (data.labels[s]) return data.labels[s];
    s = s.replace(/[-_]/g, " ");
    return s.charAt(0).toUpperCase() + s.slice(1);
  }
  var PLURAL = { technology: "technologies", "IP address": "IP addresses", "kind of finding": "kinds of finding" };
  function some(n, noun) { return number.format(n) + " " + (n === 1 ? noun : PLURAL[noun] || noun + "s"); }
  function sev(i) { return el("span", "sev sev-" + (SEV[i] || "none"), el("i"), SEV[i] ? label(SEV[i]) : "No findings"); }
  function score(n) { return el("span", n >= 70 ? "score top" : "score", String(n)); }
  function flag(text) { return text ? el("span", "flag new", text) : null; }
  function query(id, args) {
    var p = new URLSearchParams();
    Object.keys(args).forEach(function (k) { if (args[k] !== "" && args[k] !== undefined) p.set(k, args[k]); });
    return "#" + id + (p.toString() ? "?" + p : "");
  }
  function link(hash, text, cls) {
    var a = el("a", cls, text);
    a.href = hash;
    return a;
  }
  function but(args, more) { return Object.assign({}, args, more); }
  function say(text) { $("say").textContent = text; }
  // The host is what identifies an address, so it stands out.
  function addr(u) {
    var m = /^([a-z]+:\/\/)?([^\/?#]+)([^]*)$/i.exec(u), f = document.createDocumentFragment();
    if (!m) { f.append(u); return f; }
    f.append(el("span", "dim", m[1] || ""), el("b", "", m[2]), el("span", "dim", m[3]));
    return f;
  }
  function copier(name, cls, text) {
    var b = button(cls, name, function () {
      var content = text();
      function done(ok) { b.textContent = ok ? "Copied" : "Copy failed"; say(b.textContent); setTimeout(function () { b.textContent = name; }, 1500); }
      function old() {
        var t = el("textarea"), ok = false;
        t.value = content;
        document.body.append(t);
        t.select();
        try { ok = document.execCommand("copy"); } catch (x) { /* reported below */ }
        t.remove();
        b.focus();
        done(ok);
      }
      if (navigator.clipboard) navigator.clipboard.writeText(content).then(function () { done(true); }, old);
      else old();
    });
    return b;
  }

  // Settings and marks stay in this browser. Without storage they last until
  // the page closes.
  function stored(key) { try { return JSON.parse(localStorage.getItem(key)); } catch (x) { return null; } }
  function store(key, v) { try { localStorage.setItem(key, JSON.stringify(v)); } catch (x) { /* not stored */ } }
  var prefs = stored("httpxray-view") || {};

  // ---- Data ----
  // data holds the rules, technologies and ports. col holds one list per
  // column: numbers per URL in lower case, the texts they stand for in upper
  // case. A URL is its number in those lists.
  var data = { labels: {} }, col = {}, total = 0, ready = false;
  var start, bits, main; // per URL: its first finding, its severities, its main rule
  var techsOf = [], setSize; // confirmed technologies of each set

  async function unpack(text) {
    var raw = atob(text.trim()), bytes = new Uint8Array(raw.length);
    for (var i = 0; i < raw.length; i++) bytes[i] = raw.charCodeAt(i);
    return JSON.parse(await new Response(new Blob([bytes]).stream().pipeThrough(new DecompressionStream("gzip"))).text());
  }
  async function load() {
    var parts = Array.from(document.querySelectorAll("script.data")), lists = {};
    for (var i = 0; i < parts.length; i++) {
      var piece = await unpack(parts[i].textContent);
      parts[i].remove();
      if (i === 0) data = piece;
      else Object.keys(piece).forEach(function (k) { (lists[k] = lists[k] || []).push(piece[k]); });
      $("loading").textContent = "Opening the results, " + Math.round(100 * (i + 1) / parts.length) + "%";
    }
    Object.keys(lists).forEach(function (k) {
      var all = lists[k].length === 1 ? lists[k][0] : [].concat.apply([], lists[k]);
      col[k] = typeof all[0] === "number" ? Int32Array.from(all) : all;
    });
    ["rule", "field", "evidence", "dtech", "dversion", "dmaybe", "product"].forEach(function (k) { col[k] = col[k] || new Int32Array(0); });
    ["VERSION", "EVIDENCE", "FIELD", "SERVER", "HOST", "ROOT", "IP"].forEach(function (k) { col[k] = col[k] || [""]; });
    total = data.rows;
    start = new Uint32Array(total + 1);
    bits = new Uint8Array(total);
    main = new Int32Array(total);
    for (var r = 0; r < total; r++) {
      var end = start[r + 1] = start[r] + col.count[r], best = -1;
      for (var f = start[r]; f < end; f++) {
        var rule = col.rule[f] >> 1, s = data.rules[rule].s;
        bits[r] |= 1 << s;
        if (best < 0 || s < data.rules[best].s) best = rule;
      }
      if (best < 0) bits[r] = NONE;
      main[r] = best;
    }
    setSize = new Uint32Array((col.sets || []).length);
    for (r = 0; r < total; r++) setSize[col.tech[r]]++;
    techsOf = (col.sets || []).map(function (set) {
      return set.filter(function (d) { return !col.dmaybe[d]; }).map(function (d) { return col.dtech[d]; });
    });
    ready = true;
  }

  function host(r) { return col.HOST[col.host[r]]; }
  function url(r) { return ["", "http://", "https://", ""][col.scheme[r]] + (col.scheme[r] ? host(r) : "") + col.REST[col.rest[r]]; }
  function text(name, r) { return col[name.toUpperCase()][col[name][r]]; }
  function worst(r) { return bits[r] === NONE ? 5 : data.rules[main[r]].s; }

  // ---- Search ----
  // A search is a list of words that all have to match. A word can name a
  // field, as in tech:nginx, be "a phrase", or start with - to exclude.
  var FIELDS = { host: ["host"], subdomain: ["host"], domain: ["root"], title: ["title"], server: ["server"], ip: ["ip"], cdn: ["cdn"], cname: ["cname"],
    location: ["location"], type: ["ctype"], path: ["rest"], url: [], tech: [], port: [], status: [], severity: [], sev: [], category: [], cat: [], tag: [], finding: [], evidence: [], kind: [], score: [] };
  var ANY = ["host", "rest", "title", "server", "ip", "cdn", "location", "cname"];
  function words(q) {
    var out = [], re = /(-?)(?:([a-z]+):)?(?:"([^"]*)"?|(\S+))/gi, m;
    while ((m = re.exec(q || ""))) {
      var key = (m[2] || "").toLowerCase(), w = (m[3] === undefined ? m[4] : m[3]).toLowerCase();
      if (key && !FIELDS[key]) { w = key + ":" + w; key = ""; } // such as https://
      if (w) out.push({ not: !!m[1], key: key, w: w });
    }
    return out;
  }
  // hits says which texts of a list contain w.
  var low = {};
  function hits(name, w) {
    var l = low[name] = low[name] || col[name].map(function (s) { return s.toLowerCase(); });
    var out = new Uint8Array(l.length);
    out.any = false;
    for (var i = 0; i < l.length; i++) if (l[i].indexOf(w) >= 0) { out[i] = 1; out.any = true; }
    return out;
  }
  function statusIs(w) {
    if (w === "none") return function (r) { return !col.status[r]; };
    if (/^[1-5]xx$/.test(w)) return function (r) { return (col.status[r] / 100 | 0) === +w[0]; };
    return function (r) { return col.status[r] === +w; };
  }
  function ruleIs(key, w) {
    return function (x) {
      switch (key) {
        case "sev": case "severity": return SEV[x.s] === w;
        case "cat": case "category": return (x.k + " " + label(x.k)).toLowerCase().indexOf(w) >= 0;
        case "tag": return (x.t || []).indexOf(w) >= 0;
        case "finding": return (x.n + " " + x.i).toLowerCase().indexOf(w) >= 0;
      }
      return [x.n, x.i, label(x.k), (x.t || []).join(" ")].join(" ").toLowerCase().indexOf(w) >= 0;
    };
  }
  // found marks the URLs that a word matches. Results are kept, because people
  // refine a search one word at a time.
  var founds = new Map();
  function found(x) {
    var id = x.key + ":" + x.w, out = founds.get(id), k = x.key, w = x.w, r;
    if (out) return out;
    out = new Uint8Array(total);
    function each(test) { for (r = 0; r < total; r++) if (!out[r] && test(r)) out[r] = 1; }
    (k ? FIELDS[k] : ANY).forEach(function (name) {
      var h = hits(name.toUpperCase(), w), c = col[name];
      if (h.any) for (r = 0; r < total; r++) out[r] |= h[c[r]];
    });
    if (!k || k === "tech") {
      var at = k ? w.indexOf("/") : -1, name = at > 0 ? w.slice(0, at) : w, version = at > 0 ? w.slice(at + 1) : "";
      var yes = data.techs.map(function (t) { return t.n.toLowerCase().indexOf(name) >= 0; });
      var sets = (col.sets || []).map(function (set) {
        return set.some(function (d) { return yes[col.dtech[d]] && !col.dmaybe[d] && col.VERSION[col.dversion[d]].toLowerCase().indexOf(version) === 0; });
      });
      each(function (r) { return sets[col.tech[r]]; });
    }
    if (!k || ["sev", "severity", "cat", "category", "tag", "finding", "evidence"].indexOf(k) >= 0) {
      var rules = data.rules.map(k === "evidence" ? function () { return false; } : ruleIs(k, w)), ev = !k || k === "evidence" ? hits("EVIDENCE", w) : null;
      each(function (r) {
        for (var f = start[r]; f < start[r + 1]; f++) if (rules[col.rule[f] >> 1] || ev && ev[col.evidence[f]]) return true;
        return false;
      });
    }
    if (k === "url" || !k && /[\/:?#]/.test(w)) each(function (r) { return url(r).toLowerCase().indexOf(w) >= 0; });
    if (k === "status") each(statusIs(w));
    if (k === "score") each(function (r) { return col.score[r] >= +w; });
    if (k === "port") each(function (r) { return data.ports[col.port[r]].n === w; });
    if (k === "kind") each(function (r) { return (text("class", r) + " " + label(text("class", r))).toLowerCase().indexOf(w) >= 0; });
    if (founds.size > 30) founds.delete(founds.keys().next().value);
    founds.set(id, out);
    return out;
  }
  // has says whether a text matches a search without fields.
  function has(hay, list) {
    return list.every(function (x) { return (hay.indexOf(x.key ? x.key + ":" + x.w : x.w) >= 0) !== x.not; });
  }

  // select finds the URLs that meet all filters. per counts them by severity
  // before the filter on severity; the last number is for no findings.
  function select(s, hosts) {
    var tests = [], r, i;
    function is(name, v) {
      var id = col[name.toUpperCase()].indexOf(v), c = col[name];
      tests.push(function (r) { return c[r] === id; });
    }
    if (s.domain) is("root", s.domain);
    if (s.host) is("host", s.host);
    if (s.ip) is("ip", s.ip);
    if (s.header) is("server", s.header);
    if (s.class) is("class", s.class);
    if (s.change) is("change", s.change);
    if (s.cdn) is("cdn", s.cdn);
    if (s.server) {
      var p = data.products.indexOf(s.server);
      tests.push(function (r) { return col.product[col.server[r]] === p && p > 0; });
    }
    if (s.port) {
      var port = data.ports.map(function (x, i) { return i > 0 && (x.n === s.port || portKey(x) === s.port); });
      tests.push(function (r) { return port[col.port[r]]; });
    }
    if (s.tech) {
      var t = data.techs.findIndex(function (x) { return x.i === s.tech; });
      var sets = col.sets.map(function (set) {
        return set.some(function (d) { return col.dtech[d] === t && !col.dmaybe[d] && (!s.version || col.VERSION[col.dversion[d]] === s.version); });
      });
      tests.push(function (r) { return sets[col.tech[r]]; });
    }
    if (s.status) tests.push(statusIs(s.status));
    if (s.score) {
      var range = s.score.split("-");
      tests.push(function (r) { return col.score[r] >= +range[0] && col.score[r] <= +range[1]; });
    }
    if (s.front) tests.push(function (r) { return col.front[r] === ["none", "shield", "cloud"].indexOf(s.front); });
    if (s.same) tests.push(function (r) { return col.same[r] === +s.same; });
    if (s.changed) tests.push(function (r) { return col.change[r] > 0; });
    if (s.show === "found") tests.push(function (r) { return bits[r] !== NONE; });
    if (s.show === "done") tests.push(isChecked);
    if (s.show === "todo") tests.push(function (r) { return !isChecked(r); });
    words(s.q).forEach(function (x) {
      var f = found(x), want = x.not ? 0 : 1;
      tests.push(function (r) { return f[r] === want; });
    });
    // One finding has to meet all conditions on findings.
    var onFindings = s.cat || s.tag || s.finding || s.show === "new", rules = onFindings && data.rules.map(function (x) {
      return (!s.cat || x.k === s.cat) && (!s.tag || (x.t || []).indexOf(s.tag) >= 0) && (!s.finding || x.i === s.finding);
    });
    var want = (s.sev || "").split(",").reduce(function (m, x) { return x === "none" ? m | NONE : SEV.indexOf(x) < 0 ? m : m | 1 << SEV.indexOf(x); }, 0);
    var out = new Uint32Array(total), n = 0, per = [0, 0, 0, 0, 0, 0], seen = hosts && new Uint8Array(col.HOST.length);
    next: for (r = 0; r < total; r++) {
      for (i = 0; i < tests.length; i++) if (!tests[i](r)) continue next;
      var b = bits[r];
      if (onFindings) {
        b = 0;
        for (var f = start[r]; f < start[r + 1]; f++) {
          var x = col.rule[f];
          if (rules[x >> 1] && (s.show !== "new" || x & 1)) b |= 1 << data.rules[x >> 1].s;
        }
        if (!b) continue;
      }
      if (seen) seen[col.host[r]] |= b;
      else for (i = 0; i < 6; i++) if (b & 1 << i) per[i]++;
      if (!want || b & want) out[n++] = r;
    }
    if (seen) for (r = 0; r < seen.length; r++) for (i = 0; i < 6; i++) if (seen[r] & 1 << i && (i < 5 || seen[r] === NONE)) per[i]++;
    return { rows: out.subarray(0, n), per: per };
  }
  function countHosts(rows) {
    var seen = new Uint8Array(col.HOST.length), n = 0;
    for (var i = 0; i < rows.length; i++) { var h = col.host[rows[i]]; if (!seen[h]) { seen[h] = 1; n++; } }
    return n;
  }

  // ---- Groups ----
  // group counts what belongs to each of n keys: URLs, subdomains, domains and
  // findings by severity. keys(r, add) names the keys of a URL.
  var NOTHING = [0, 0, 0, 0, 0];
  function group(rows, n, keys) {
    var size = new Uint32Array(n + 1), i, k;
    function count(k) { size[k + 1]++; }
    for (i = 0; i < rows.length; i++) keys(rows[i], count);
    for (k = 0; k < n; k++) size[k + 1] += size[k];
    var at = size.slice(), list = new Uint32Array(size[n]), row;
    function put(k) { list[at[k]++] = row; }
    for (i = 0; i < rows.length; i++) { row = rows[i]; keys(row, put); }
    var hosts = new Int32Array(col.HOST.length).fill(-1), roots = new Int32Array(col.ROOT.length).fill(-1), out = [];
    for (k = 0; k < n; k++) {
      if (size[k] === size[k + 1]) continue;
      var e = { at: k, u: size[k + 1] - size[k], s: 0, o: 0, v: NOTHING, p: 0, first: list[size[k]] };
      for (i = size[k]; i < size[k + 1]; i++) {
        var r = list[i];
        if (hosts[col.host[r]] !== k) { hosts[col.host[r]] = k; e.s++; }
        if (roots[col.root[r]] !== k) { roots[col.root[r]] = k; e.o++; }
        if (col.score[r] > e.p) e.p = col.score[r];
        if (bits[r] === NONE) continue;
        if (e.v === NOTHING) e.v = [0, 0, 0, 0, 0];
        for (var f = start[r]; f < start[r + 1]; f++) e.v[data.rules[col.rule[f] >> 1].s]++;
      }
      out.push(e);
    }
    return out;
  }
  function by(name) { var c = col[name]; return function (r, add) { add(c[r]); }; }
  function byTech(r, add) { var l = techsOf[col.tech[r]]; for (var i = 0; i < l.length; i++) add(l[i]); }
  function byProduct(r, add) { var p = col.product[col.server[r]]; if (p) add(p); }
  function byPort(r, add) { if (col.port[r]) add(col.port[r]); }
  function byIP(r, add) { if (col.ip[r]) add(col.ip[r]); }
  function byRule(r, add) {
    for (var f = start[r]; f < start[r + 1]; f++) {
      var x = col.rule[f] >> 1, seen = false;
      for (var g = start[r]; g < f; g++) if (col.rule[g] >> 1 === x) seen = true;
      if (!seen) add(x);
    }
  }
  var everything = function () {
    var all = new Uint32Array(total);
    for (var r = 0; r < total; r++) all[r] = r;
    everything = function () { return all; };
    return all;
  };
  function named(list, name) { list.forEach(function (e) { e.n = e.key = name(e.at); e.text = e.n.toLowerCase(); }); return list; }
  function portKey(p) { return p.n + "/" + (p.s || ""); }
  // How urgent a group is: critical findings first, then high ones, and so on.
  function urgency(e) { return e.v.reduce(function (n, x) { return n * 1000 + Math.min(x, 999); }, 0); }
  // versions lists what a technology or server was seen as, most used first.
  function most(counts) { return Object.keys(counts).map(function (k) { return [k, counts[k]]; }).sort(function (a, b) { return b[1] - a[1] || (a[0] < b[0] ? -1 : 1); }); }
  function versions(tech) {
    if (!versions.all) {
      versions.all = data.techs.map(function () { return {}; });
      (col.sets || []).forEach(function (set, i) {
        set.forEach(function (d) {
          var v = col.VERSION[col.dversion[d]], all = versions.all[col.dtech[d]];
          if (v && !col.dmaybe[d]) all[v] = (all[v] || 0) + setSize[i];
        });
      });
    }
    return most(versions.all[tech]);
  }
  function headers(product) {
    if (!headers.all) {
      headers.all = data.products.map(function () { return {}; });
      for (var r = 0; r < total; r++) {
        var s = col.server[r], all = headers.all[col.product[s]];
        if (s) all[col.SERVER[s]] = (all[col.SERVER[s]] || 0) + 1;
      }
    }
    return most(headers.all[product]);
  }
  function brief(list) {
    return list.slice(0, 3).map(function (x) { return x[0] + " (" + number.format(x[1]) + ")"; }).join(", ") + (list.length > 3 ? ", " + number.format(list.length - 3) + " more" : "") || "\u2013";
  }

  // Marks are short hashes of address and rules, so a new finding makes a URL
  // unchecked again.
  var KEY = "httpxray-checked", checked = new Set(stored(KEY) || []), marks = [];
  function mark(r) {
    if (!marks[r]) {
      var ids = [];
      for (var f = start[r]; f < start[r + 1]; f++) ids.push(data.rules[col.rule[f] >> 1].i);
      var s = url(r) + "\n" + ids.sort().join(), x = 0xdeadbeef, y = 0x41c6ce57;
      for (var i = 0; i < s.length; i++) {
        var c = s.charCodeAt(i);
        x = Math.imul(x ^ c, 2654435761);
        y = Math.imul(y ^ c, 1597334677);
      }
      marks[r] = (x >>> 0).toString(36) + (y >>> 0).toString(36);
    }
    return marks[r];
  }
  function isChecked(r) { return checked.size > 0 && checked.has(mark(r)); }
  function checkbox(r, after) {
    var box = el("input");
    box.type = "checkbox";
    box.checked = isChecked(r);
    box.addEventListener("change", function () {
      checked = new Set(stored(KEY) || checked); // another report may have added marks
      if (box.checked) checked.add(mark(r)); else checked.delete(mark(r));
      store(KEY, Array.from(checked));
      after();
    });
    return box;
  }

  // ---- Views ----
  // The address holds the view, its filters and the open entry:
  // #urls?sev=high&q=login&open=12
  var views = {}, now = "", panel = $("panel"), opened = null, everywhere = $("everywhere");

  function read() {
    var h = location.hash.slice(1), at = h.indexOf("?"), id = at < 0 ? h : h.slice(0, at), args = {};
    new URLSearchParams(at < 0 ? "" : h.slice(at + 1)).forEach(function (v, k) { args[k] = v; });
    return { id: $(id) && $(id).tagName === "SECTION" ? id : "overview", args: args };
  }
  function write(id, state) {
    try { history.replaceState(null, "", query(id, state)); } catch (x) { /* the filters still work */ }
  }
  function go(first) {
    var r = read(), moved = now !== r.id;
    close(false);
    now = r.id;
    document.querySelectorAll("main > section").forEach(function (s) { s.classList.toggle("now", s.id === now); });
    document.querySelectorAll("#nav a").forEach(function (a) {
      if (a.hash === "#" + now) a.setAttribute("aria-current", "page"); else a.removeAttribute("aria-current");
    });
    var typing = document.activeElement === everywhere;
    if (!typing) { menu(false); everywhere.value = now === "search" ? r.args.q || "" : ""; }
    if (!first) scrollTo(0, 0);
    if (!first && moved && !typing) $("h-" + now).focus({ preventScroll: true });
    $("loading").hidden = ready || !views[now] && now !== "search";
    if (ready && views[now]) views[now].show(r.args);
    if (ready && now === "search") searchAll(r.args.q || "");
  }

  // sorted orders rows by v. Whole numbers are sorted together with their
  // position in one number, which is many times faster than comparing rows.
  function sorted(rows, v, down) {
    var n = rows.length, out = rows.slice(), i;
    if (n < 2) return out;
    if (typeof v(rows[0]) === "number") {
      var k = new Float64Array(n), top = 0, span = Math.pow(2, Math.ceil(Math.log2(n)));
      for (i = 0; i < n; i++) { k[i] = v(rows[i]); if (k[i] > top) top = k[i]; }
      if (top * span < Math.pow(2, 52)) {
        for (i = 0; i < n; i++) k[i] = (down ? top - k[i] : k[i]) * span + i;
        k.sort();
        for (i = 0; i < n; i++) out[i] = rows[k[i] % span];
        return out;
      }
    } else {
      k = new Array(n);
      for (i = 0; i < n; i++) k[i] = v(rows[i]);
    }
    var order = new Uint32Array(n), d = down ? -1 : 1;
    for (i = 0; i < n; i++) order[i] = i;
    order.sort(function (a, b) { return k[a] === k[b] ? a - b : k[a] < k[b] ? -d : d; });
    for (i = 0; i < n; i++) out[i] = rows[order[i]];
    return out;
  }
  // rank gives each text of a list its place in the alphabet.
  var ranks = {};
  function rank(name) {
    if (!ranks[name]) {
      var l = col[name], order = new Uint32Array(l.length), out = new Uint32Array(l.length);
      for (var i = 0; i < l.length; i++) order[i] = i;
      order.sort(function (a, b) { return l[a] < l[b] ? -1 : l[a] > l[b] ? 1 : 0; });
      for (i = 0; i < l.length; i++) out[order[i]] = i;
      ranks[name] = out;
    }
    return ranks[name];
  }

  var SIZES = [10, 25, 50, 100, 250, 500], HIDDEN = { sort: 1, page: 1, open: 1 };
  // view is a list with search, filters, sorting, pages and details.
  // conf.run(state) returns the rows that meet the filters and, as per, how many
  // there are of each severity.
  function view(id, conf) {
    var box = $("t-" + id);
    if (!box) return;
    var state = {}, list = [], page = 0, size = SIZES.indexOf(prefs.size) < 0 ? 25 : prefs.size, wait = 0, at = -1, shown = [], result;
    var cols = conf.cols, only = el("div", "only"), bar = el("div", (conf.picks || []).length > 2 ? "bar rich" : "bar"), pills = el("div", "sevs"), count = el("div", "count"), head = el("tr"), body = el("tbody"), pager = el("div", "pager");

    var search = el("input");
    search.type = "search";
    search.autocomplete = "off";
    search.spellcheck = false;
    search.placeholder = conf.hint;
    search.addEventListener("input", function () { clearTimeout(wait); wait = setTimeout(function () { set("q", search.value.trim()); }, 200); });
    bar.append(el("label", "", conf.find, search));
    var picks = (conf.picks || []).map(function (p) {
      var s = el("select");
      [["", "All"]].concat(p.options).forEach(function (o) {
        var e = el("option", "", o[1]);
        e.value = o[0];
        s.append(e);
      });
      s.addEventListener("change", function () { set(p.key, s.value); });
      bar.append(el("label", "", p.name, s));
      return { key: p.key, select: s };
    });
    var sorter = el("select");
    cols.forEach(function (c, i) {
      if (!c.v) return;
      var e = el("option", "", c.h);
      e.value = i;
      sorter.append(e);
    });
    sorter.addEventListener("change", function () { sortBy(+sorter.value, !!cols[sorter.value].down); });
    bar.append(el("label", "sorter", "Sort by", sorter));
    pills.setAttribute("role", "group");
    pills.setAttribute("aria-label", "Severity");
    var pill = SEV.concat(conf.clean ? "none" : []).map(function (name, i) {
      var n = el("span"), b = button("pill", sev(i), function () {
        var on = (state.sev || "").split(",").filter(Boolean), k = on.indexOf(name);
        if (k < 0) on.push(name); else on.splice(k, 1);
        set("sev", on.join());
      });
      b.append(n);
      pills.append(b);
      return { button: b, count: n, name: name };
    });

    cols.forEach(function (c, i) {
      var th = el("th", (c.num ? "num " : "") + (c.cls || ""));
      th.scope = "col";
      if (c.v) th.append(button("", c.h, function () {
        sortBy(i, current()[0] === i ? !current()[1] : !!c.down);
      })); else th.append(c.h);
      head.append(th);
    });
    box.append(only, bar, pills, count, el("table", "", el("thead", "", head), body), pager);

    function current() {
      var m = /^(\d+)(d?)$/.exec(state.sort || "");
      return m && cols[m[1]] && cols[m[1]].v ? [+m[1], !!m[2]] : [conf.sort, !!cols[conf.sort].down];
    }
    function sortBy(i, down) { set("sort", i === conf.sort && down === !!cols[i].down ? "" : i + (down ? "d" : "")); }
    function set(k, v) {
      if (opened === me) close(false);
      state[k] = v;
      delete state.page;
      page = 0;
      write(id, state);
      update();
    }
    function filters() {
      var s = {};
      Object.keys(state).forEach(function (k) { if (!HIDDEN[k] && state[k]) s[k] = state[k]; });
      return s;
    }
    function update() {
      var order = current(), want = (state.sev || "").split(",");
      result = conf.run(state);
      list = sorted(result.rows, cols[order[0]].v, order[1]);
      if (document.activeElement !== search) search.value = state.q || "";
      picks.forEach(function (p) {
        p.select.value = state[p.key] || "";
        if (p.select.selectedIndex < 0) p.select.value = "";
      });
      sorter.value = order[0];
      pill.forEach(function (p, i) {
        p.count.textContent = number.format(result.per[i]);
        p.button.setAttribute("aria-pressed", want.indexOf(p.name) >= 0);
        p.button.classList.toggle("zero", !result.per[i]);
      });
      Array.prototype.forEach.call(head.children, function (th, i) {
        if (i === order[0]) th.setAttribute("aria-sort", order[1] ? "descending" : "ascending"); else th.removeAttribute("aria-sort");
      });
      context();
      draw();
    }
    // context names the filters that a link brought along.
    function context() {
      only.replaceChildren();
      var n = 0;
      Object.keys(state).forEach(function (k) {
        if (!CHIPS[k] || !state[k]) return;
        if (!n++) only.append(el("span", "", "Only"));
        var name = CHIPS[k](state[k]), b = button("chip", el("span", "", name), function () { set(k, ""); if (k === "tech") set("version", ""); });
        b.append(el("span", "x", "\u00d7"));
        b.setAttribute("aria-label", "Remove filter: " + name);
        only.append(b);
      });
      if (conf.switch) only.append(conf.switch(filters(), result));
    }
    function summary() {
      var of = conf.total(), n = list.length, text = n === of ? some(n, conf.noun) : number.format(n) + " of " + some(of, conf.noun);
      if (n > size) text = number.format(page * size + 1) + "\u2013" + number.format(Math.min(n, (page + 1) * size)) + " of " + text;
      if (n > size && n !== of) text = number.format(page * size + 1) + "\u2013" + number.format(Math.min(n, (page + 1) * size)) + " of " + number.format(n) + " that match (" + some(of, conf.noun) + " in all)";
      count.replaceChildren(el("span", "", text));
      if (Object.keys(filters()).length) {
        count.append(button("btn", "Clear filters", function () {
          if (opened === me) close(false);
          state = { sort: state.sort };
          search.value = "";
          page = 0;
          write(id, state);
          update();
          search.focus();
        }));
      }
      if (conf.copy && n) count.append(copier("Copy " + some(n, conf.noun), "btn", function () { return Array.from(list, conf.copy).join("\n"); }));
      return text;
    }
    function draw() {
      var pages = Math.max(1, Math.ceil(list.length / size));
      page = Math.min(Math.max(page, 0), pages - 1);
      say(summary());
      shown = Array.from(list.slice(page * size, (page + 1) * size), function (r, i) {
        var tr = el("tr"), n = page * size + i;
        cols.forEach(function (c) {
          var content = c.c ? c.c(r) : c.v(r);
          if (typeof content === "number") content = number.format(content);
          if (c.open) {
            content = button("open " + (c.cls || ""), content, function () { open(n); });
            content.setAttribute("aria-haspopup", "dialog");
          }
          tr.append(el("td", (c.num ? "num " : "") + (c.cls || ""), content, c.after ? c.after(r) : null));
        });
        if (conf.done) tr.classList.toggle("done", conf.done(r));
        tr.addEventListener("click", function (e) {
          if (!e.target.closest("button,a,input") && !String(getSelection())) open(n);
        });
        return tr;
      });
      body.replaceChildren.apply(body, shown);
      if (!list.length) {
        var td = el("td", "empty", conf.total() ? "Nothing matches these filters." : conf.none || "The scan has none.");
        td.colSpan = cols.length;
        body.append(el("tr", "", td));
      }
      paging(pages);
      highlight();
    }
    function turn(to) {
      page = to;
      state.page = page ? page + 1 : "";
      draw();
      write(id, state);
      box.scrollIntoView();
    }
    function paging(pages) {
      if (list.length <= SIZES[0]) { pager.replaceChildren(); return; }
      function to(name, p, off) { var b = button("btn", name, function () { turn(p); }); b.disabled = off; return b; }
      var jump = el("input"), per = el("select");
      jump.type = "number";
      jump.min = 1;
      jump.max = pages;
      jump.value = page + 1;
      jump.addEventListener("change", function () { turn(Math.min(Math.max(parseInt(jump.value, 10) || 1, 1), pages) - 1); });
      SIZES.forEach(function (n) { per.append(el("option", "", String(n))); });
      per.value = size;
      per.addEventListener("change", function () {
        page = Math.floor(page * size / per.value);
        size = prefs.size = +per.value;
        store("httpxray-view", prefs);
        turn(page);
      });
      pager.replaceChildren(to("First", 0, page === 0), to("Previous", page - 1, page === 0), to("Next", page + 1, page === pages - 1), to("Last", pages - 1, page === pages - 1),
        el("label", "", "Page", jump, "of " + number.format(pages)), el("label", "", "Rows per page", per));
    }

    // Details.
    function highlight() {
      shown.forEach(function (tr, i) { tr.classList.toggle("on", opened === me && page * size + i === at); });
    }
    function open(n) {
      var fresh = opened !== me;
      if (Math.floor(n / size) !== page) { page = Math.floor(n / size); state.page = page ? page + 1 : ""; draw(); }
      at = n;
      opened = me;
      var r = list[n], title = el("h2", ""), content = el("div", "pb");
      title.id = "p-title";
      title.tabIndex = -1;
      var prev = button("btn", "Previous", function () { step(-1); }), next = button("btn", "Next", function () { step(1); });
      prev.disabled = n === 0;
      next.disabled = n === list.length - 1;
      content.append(title);
      conf.panel(r, title, content, function () { var tr = shown[at - page * size]; if (tr && conf.redraw) conf.redraw(tr, r); }, filters());
      panel.replaceChildren(el("div", "ph", el("span", "", number.format(n + 1) + " of " + number.format(list.length)), prev, next, button("btn", "Close", function () { close(true); })), content);
      panel.hidden = false;
      root.classList.add("paned");
      state.open = conf.key(r);
      write(id, state);
      highlight();
      title.focus({ preventScroll: true });
      if (fresh) shown[n - page * size].scrollIntoView({ block: "nearest" });
    }
    function step(d) {
      var n = at + d;
      if (n < 0 || n >= list.length) return;
      open(n);
      shown[n - page * size].scrollIntoView({ block: "nearest" });
    }
    var me = {
      show: function (args) {
        state = args;
        page = (parseInt(args.page, 10) || 1) - 1;
        search.value = args.q || "";
        update();
        if (args.open === undefined) return;
        for (var i = 0; i < list.length; i++) if (String(conf.key(list[i])) === args.open) { open(i); return; }
      },
      step: step,
      search: search,
      find: conf.find,
      conf: conf,
      closed: function (back) {
        var tr = shown[at - page * size];
        at = -1;
        delete state.open;
        if (back) write(id, state);
        highlight();
        if (back && tr) tr.querySelector(".open").focus();
      }
    };
    views[id] = me;
  }
  function close(back) {
    if (!opened) return;
    var v = opened;
    opened = null;
    panel.hidden = true;
    root.classList.remove("paned");
    v.closed(back);
  }

  // Filters that links bring along, in words.
  function techName(key) { var t = data.techs.find(function (x) { return x.i === key; }); return t ? t.n : key; }
  function ruleName(id) { var x = data.rules.find(function (x) { return x.i === id; }); return x ? x.n : id; }
  var CHIPS = {
    domain: function (v) { return "Domain: " + v; }, host: function (v) { return "Subdomain: " + v; }, ip: function (v) { return "IP address: " + v; },
    tech: function (v) { return "Technology: " + techName(v); }, version: function (v) { return "Version: " + v; },
    server: function (v) { return "Web server: " + v; }, header: function (v) { return "Server header: " + v; },
    port: function (v) { return "Port: " + v.replace("/", " ").trim(); }, cdn: function (v) { return "CDN or cloud: " + v; },
    front: function (v) { return { shield: "Behind a CDN or WAF", cloud: "On a known cloud", none: "No CDN, WAF or cloud recorded" }[v] || v; },
    score: function (v) { return "Score: " + v; }, finding: function (v) { return "Finding: " + ruleName(v); }, change: function (v) { return "Change: " + v; },
    same: function () { return "The same answer as others on its domain"; }
  };

  // ---- Parts of the lists and details ----
  function facts(list) {
    var dl = el("dl", "facts");
    list.forEach(function (x) { if (x[1]) dl.append(el("dt", "", x[0]), el("dd", "", x[1])); });
    return dl;
  }
  function mix(v) {
    var box = el("div", "mix"), said = [];
    v.forEach(function (n, i) {
      if (!n) return;
      var p = el("i", "sev-" + SEV[i]);
      p.style.flexGrow = n;
      box.append(p);
      said.push(number.format(n) + " " + SEV[i]);
    });
    if (!said.length) return el("span", "dim", "None");
    box.setAttribute("role", "img");
    box.setAttribute("aria-label", said.join(", "));
    box.title = said.join(", ");
    return box;
  }
  // tally is a list of links with the number behind each.
  function tally(list) {
    var ul = el("ul", "tally");
    list.forEach(function (x) { ul.append(el("li", "", x[3] === undefined ? null : sev(x[3]), link(x[1], x[0]), el("b", "", number.format(x[2])))); });
    return ul;
  }
  function options(values) {
    return Array.from(new Set(values)).map(function (k) { return [k, label(k)]; }).sort(function (a, b) { return a[1] < b[1] ? -1 : 1; });
  }
  function tags() { return Array.from(new Set([].concat.apply([], data.rules.map(function (x) { return x.t || []; })))).sort().map(function (t) { return [t, t]; }); }
  function categories() { return options(data.rules.map(function (x) { return x.k; })); }

  // insight fills the details of anything that stands for several URLs: what
  // was found on them, the URLs, and what else they have in common. Each line
  // leads to the URLs it counts.
  function insight(box, args, not) {
    var rows = select(args).rows, hosts = countHosts(rows);
    function top(n, keys, max, line, order) {
      var size = new Uint32Array(n), list = [], i;
      function add(k) { if (!size[k]++) list.push(k); }
      for (i = 0; i < rows.length; i++) keys(rows[i], add);
      list.sort(order ? function (a, b) { return order(a) - order(b) || size[b] - size[a]; } : function (a, b) { return size[b] - size[a]; });
      var out = el("div", "", tally(list.slice(0, max).map(function (k) { return line(k, size[k]); })));
      if (list.length > max) {
        var more = button("btn", "Show " + number.format(Math.min(list.length, 200) - max) + " more", function () {
          out.replaceChildren(tally(list.slice(0, 200).map(function (k) { return line(k, size[k]); })));
        });
        out.append(more);
      }
      return list.length ? [out, list.length] : null;
    }
    function section(title, part) { if (part) box.append(el("h3", "", title + " (" + number.format(part[1]) + ")"), part[0]); }
    var acts = el("div", "acts", link(query("urls", args), "Show " + (rows.length === 1 ? "its URL" : "all " + some(rows.length, "URL")), "btn main"));
    if (hosts > 1) acts.append(link(query("subdomains", args), "Show " + some(hosts, "subdomain"), "btn"));
    box.append(acts);
    return function () {
      if (not !== "finding") section("Findings", top(data.rules.length, byRule, 6, function (k, n) {
        return [data.rules[k].n, query("urls", but(args, { finding: data.rules[k].i })), n, data.rules[k].s];
      }, function (k) { return data.rules[k].s; }));
      var ul = el("ul", "egs");
      rows.slice(0, 6).forEach(function (r) {
        var proof = null;
        if (args.finding) for (var f = start[r]; f < start[r + 1]; f++) {
          if (!proof && data.rules[col.rule[f] >> 1].i === args.finding && col.evidence[f]) proof = el("code", "", col.EVIDENCE[col.evidence[f]]);
        }
        var a = link(query("urls", but(args, { open: r })), addr(url(r)));
        ul.append(el("li", "", score(col.score[r]), el("div", "addr", a, text("title", r) ? el("span", "ttl", text("title", r)) : null, proof)));
      });
      box.append(el("h3", "", rows.length > 6 ? "Best-scoring URLs" : "URLs"), ul);
      if (hosts > 1) section("Subdomains", top(col.HOST.length, by("host"), 6, function (k, n) { return [col.HOST[k], query("subdomains", { open: col.HOST[k] }), n]; }));
      if (not !== "tech") section("Technologies", top(data.techs.length, byTech, 8, function (k, n) { return [data.techs[k].n, query("urls", but(args, { tech: data.techs[k].i })), n]; }));
      if (not !== "port") section("Ports", top(data.ports.length, byPort, 6, function (k, n) { return [(data.ports[k].n + " " + (data.ports[k].s || "")).trim(), query("urls", but(args, { port: portKey(data.ports[k]) })), n]; }));
      section("Status codes", top(1000, function (r, add) { add(col.status[r] % 1000); }, 8, function (k, n) { return [k ? String(k) : "No response", query("urls", but(args, { status: k || "none" })), n]; }));
    };
  }

  // ---- URLs, subdomains and changes ----
  function redraw(tr, r) {
    tr.classList.toggle("done", isChecked(r));
    tr.querySelector("input").checked = isChecked(r);
  }
  function sides(on, args, urls, hosts) {
    function side(id, n, noun) {
      var a = link(query(id, args), some(n, noun));
      if (id === on) a.setAttribute("aria-current", "true");
      return a;
    }
    return el("span", "sides", side("urls", urls, "URL"), side("subdomains", hosts, "subdomain"));
  }
  function rows(id, base) {
    var HELP = "Words, or tech:nginx status:403 -cdn";
    var codes = {}, kinds = {}, r, old = id === "changes", anyNew = false;
    for (r = 0; r < total; r++) { if (col.status[r]) codes[col.status[r]] = 1; kinds[text("class", r)] = 1; }
    for (r = 0; r < col.rule.length; r++) if (col.rule[r] & 1) { anyNew = true; break; }
    var show = [["found", "With findings"]].concat(anyNew ? [["new", "With new findings"]] : [], [["todo", "Not checked yet"], ["done", "Checked"]]);
    var picks = [{ key: "cat", name: "Finding category", options: categories() }, { key: "tag", name: "Tag", options: tags() },
      { key: "status", name: "Status", options: [["2xx", "2xx success"], ["3xx", "3xx redirect"], ["4xx", "4xx client error"], ["5xx", "5xx server error"], ["none", "No response"]].concat(Object.keys(codes).map(function (c) { return [c, c]; })) },
      { key: "class", name: "Kind of response", options: options(Object.keys(kinds).filter(Boolean)) }, { key: "show", name: "Show", options: show }];
    if (old) picks = [{ key: "change", name: "Change", options: col.CHANGE.slice(1).map(function (c) { return [c, label(c)]; }) }].concat(picks.slice(2, 3), picks.slice(4));
    if (id === "subdomains") { subdomains(HELP, picks); return; }
    var all = old ? select(base).rows.length : total;
    view(id, {
      noun: "URL", find: old ? "Search these changes" : "Search these URLs", hint: HELP, sort: 0, clean: true, picks: picks, key: function (r) { return r; }, copy: url,
      total: function () { return all; }, run: function (s) { return select(but(s, base)); },
      switch: old ? null : function (args, result) { return sides("urls", args, result.rows.length, countHosts(result.rows)); },
      done: isChecked, redraw: redraw,
      cols: [
        { h: "Score", num: 1, down: 1, v: function (r) { return col.score[r]; }, c: function (r) { return score(col.score[r]); } },
        { h: "URL", cls: "addr", open: 1, v: function (r) { return rank("HOST")[col.host[r]] * col.REST.length + rank("REST")[col.rest[r]]; }, c: function (r) { return addr(url(r)); }, after: function (r) {
          var b = text("change", r), t = text("title", r);
          return b || t ? el("span", "ttl", flag(b), b ? " " : null, t) : null;
        } },
        { h: "Severity", cls: "opt2", v: worst, c: function (r) { return sev(worst(r)); } },
        old ? { h: "Before", cls: "addr opt wide", v: function (r) { return rank("WAS")[col.was[r]]; }, c: function (r) { return text("was", r) || "\u2013"; } } :
          { h: "Main finding", cls: "opt wide", v: function (r) { return main[r] < 0 ? "\uffff" : data.rules[main[r]].n; }, c: function (r) {
            if (main[r] < 0) return el("span", "dim", "\u2013");
            return el("span", "", data.rules[main[r]].n, col.count[r] > 1 ? el("span", "more", " +" + (col.count[r] - 1) + " more") : null);
          } },
        { h: "Server", cls: "opt3", v: function (r) { return rank("SERVER")[col.server[r]]; }, c: function (r) { return text("server", r) || "\u2013"; } },
        { h: "Status", num: 1, cls: "opt", v: function (r) { return col.status[r]; }, c: function (r) { return col.status[r] ? String(col.status[r]) : "\u2013"; } },
        { h: "Checked", cls: "tick", v: function (r) { return isChecked(r) ? 1 : 0; }, c: function (r) {
          var box = checkbox(r, function () { redraw(box.closest("tr"), r); });
          box.setAttribute("aria-label", "Checked: " + url(r));
          return box;
        } }
      ],
      panel: urlPanel
    });
  }
  function urlPanel(r, title, box, changed) {
    title.append(addr(url(r)));
    if (text("title", r)) box.append(el("p", "ttl", text("title", r)));
    box.append(el("div", "acts", copier("Copy URL", "btn", function () { return url(r); }), el("label", "", checkbox(r, changed), "Checked"), flag(text("change", r))));
    if (text("was", r)) box.append(el("p", "", "Before: " + text("was", r)));
    box.append(el("h3", "", col.count[r] ? some(col.count[r], "finding") : "No findings"));
    var list = [];
    for (var f = start[r]; f < start[r + 1]; f++) list.push(f);
    function rule(f) { return data.rules[col.rule[f] >> 1]; }
    list.sort(function (a, b) { return rule(a).s - rule(b).s; }).forEach(function (f) {
      var x = rule(f), hit = el("div", "hit", el("h4", "", link(query("findings", { open: x.i }), x.n)), el("div", "meta", sev(x.s), el("span", "", label(x.k)), el("span", "", "Confidence: " + x.c), flag(col.rule[f] & 1 ? "New" : "")));
      if (col.evidence[f]) hit.append(el("p", "", el("span", "dim", "Found in " + text("field", f).replace(/_/g, " ") + ": "), el("code", "", text("evidence", f))));
      if (x.x) hit.append(el("p", "", x.x));
      box.append(hit);
    });
    function also(key, v, name) { return v ? link(query("urls", kv(key, v)), name || v) : ""; }
    function kv(k, v) { var o = {}; o[k] = v; return o; }
    var port = data.ports[col.port[r]], tech = el("span"), maybe = [], n = 0;
    (col.sets[col.tech[r]] || []).forEach(function (d) {
      var t = data.techs[col.dtech[d]], v = col.VERSION[col.dversion[d]];
      if (col.dmaybe[d]) { maybe.push(t.n); return; }
      tech.append(n++ ? ", " : "", link(query("urls", { tech: t.i }), t.n), v ? " " + v : "");
    });
    box.append(el("h3", "", "About this URL"), el("p", "sub", "Each link shows all URLs with the same value."), facts([
      ["Subdomain", also("host", host(r))], ["Domain", also("domain", text("root", r))], ["Score", col.score[r] + " of 100"], ["Status", also("status", col.status[r] || "none", col.status[r] ? String(col.status[r]) : "No response")],
      ["Kind of response", also("class", text("class", r), label(text("class", r)))], ["Redirects to", text("location", r)], ["Port", port.n ? also("port", portKey(port), port.n + (port.v ? " (usually " + port.v + ")" : "")) : ""],
      ["Web server", also("header", text("server", r))], ["Technologies", n ? tech : ""], ["Possibly also", maybe.join(", ")], ["IP address", also("ip", text("ip", r))],
      ["CDN or cloud", also("cdn", text("cdn", r))], ["CNAME", text("cname", r)], ["Content type", text("ctype", r)], ["Length", col.length[r] ? some(col.length[r], "byte") : ""],
      ["Same answer", col.same[r] ? also("same", col.same[r], "Show all URLs that answer like this") : ""]]));
  }

  // entities is a view of things that stand for several URLs.
  function counts() {
    return [{ h: "Findings", cls: "opt2 mixed", down: 1, v: urgency, c: function (e) { return mix(e.v); } },
      { h: "Subdomains", num: 1, down: 1, cls: "opt2", v: function (e) { return e.s; } },
      { h: "URLs", num: 1, down: 1, v: function (e) { return e.u; } }];
  }
  function sevBits(e) { return e.v.reduce(function (m, n, i) { return n ? m | 1 << i : m; }, 0) || NONE; }
  function entities(id, conf) {
    var all = null;
    function list() { return all || (all = conf.list()); }
    var bitsOf = conf.bits || sevBits;
    view(id, Object.assign({
      clean: true, key: function (e) { return e.key; }, copy: function (e) { return e.n; }, total: function () { return list().length; },
      run: function (s) {
        var per = [0, 0, 0, 0, 0, 0], q = words(s.q), want = (s.sev || "").split(",").reduce(function (m, x) { return x === "none" ? m | NONE : SEV.indexOf(x) < 0 ? m : m | 1 << SEV.indexOf(x); }, 0);
        return { per: per, rows: list().filter(function (e) {
          if (q.length && !has(e.text, q) || conf.match && !conf.match(e, s)) return false;
          var b = bitsOf(e);
          for (var i = 0; i < 6; i++) if (b & 1 << i) per[i]++;
          return !want || b & want;
        }) };
      },
      panel: function (e, title, box) {
        title.append(e.n);
        if (conf.about) conf.about(e, box);
        var rest = insight(box, conf.args(e), conf.not);
        if (conf.more) conf.more(e, box);
        rest();
      },
      list: list
    }, conf, { list: list }));
  }
  function subdomains(help, picks) {
    var all = null, plain = null, name = function (k) { return col.HOST[k]; };
    function list() { return all || (all = named(group(everything(), col.HOST.length, by("host")), name)); }
    view("subdomains", {
      noun: "subdomain", find: "Search these subdomains", hint: help, sort: 2, clean: true, picks: picks.slice(0, 4).concat({ key: "show", name: "Show", options: picks[4].options.filter(function (o) { return o[0] !== "todo" && o[0] !== "done"; }) }),
      key: function (e) { return e.key; }, copy: function (e) { return e.n; }, total: function () { return list().length; }, list: list,
      run: function (s) {
        if (!Object.keys(s).some(function (k) { return !HIDDEN[k] && s[k]; }) && plain) return plain;
        var x = select(s, true), out = { per: x.per, urls: x.rows.length, rows: x.rows.length === total ? list() : named(group(x.rows, col.HOST.length, by("host")), name) };
        if (out.urls === total) plain = out;
        return out;
      },
      switch: function (args, result) { return sides("subdomains", args, result.urls, result.rows.length); },
      cols: [
        { h: "Subdomain", cls: "addr", open: 1, v: function (e) { return rank("HOST")[e.at]; }, c: function (e) { return e.n; } },
        { h: "Domain", cls: "opt addr", v: function (e) { return rank("ROOT")[col.root[e.first]]; }, c: function (e) { return text("root", e.first); } },
        counts()[0],
        { h: "Top score", num: 1, down: 1, cls: "opt", v: function (e) { return e.p; }, c: function (e) { return score(e.p); } },
        { h: "IP address", cls: "opt3", v: function (e) { return rank("IP")[col.ip[e.first]]; }, c: function (e) { return text("ip", e.first) || "\u2013"; } },
        counts()[2]
      ],
      panel: function (e, title, box, changed, filters) {
        title.append(e.n);
        var rest = insight(box, { host: e.n }, "host");
        if (Object.keys(filters).length) box.querySelector(".acts").append(link(query("urls", but(filters, { host: e.n })), "Show the " + number.format(e.u) + " that match", "btn"));
        box.append(facts([["Domain", link(query("domains", { open: text("root", e.first) }), text("root", e.first))], ["IP address", text("ip", e.first) ? link(query("ips", { open: text("ip", e.first) }), text("ip", e.first)) : ""], ["CNAME", text("cname", e.first)]]));
        rest();
      }
    });
  }

  // ---- The other lists ----
  var CONF = ["tentative", "firm", "certain"];
  function build() {
    rows("urls", {});
    rows("subdomains", {});
    if ($("t-changes")) rows("changes", { changed: 1 });

    entities("findings", {
      noun: "kind of finding", find: "Search these findings", hint: "Name, category, tag or meaning", sort: 0, clean: false, copy: null, not: "finding",
      list: function () {
        return group(everything(), data.rules.length, byRule).map(function (e) {
          var x = e.x = data.rules[e.at];
          e.n = x.n;
          e.key = x.i;
          e.text = [x.n, x.i, label(x.k), x.d, x.x, (x.t || []).join(" ")].join(" ").toLowerCase();
          return e;
        }).sort(function (a, b) { return a.x.s - b.x.s || a.at - b.at; });
      },
      bits: function (e) { return 1 << e.x.s; }, args: function (e) { return { finding: e.key }; },
      picks: [{ key: "cat", name: "Category", options: categories() }, { key: "tag", name: "Tag", options: tags() }],
      match: function (e, s) { return (!s.cat || e.x.k === s.cat) && (!s.tag || (e.x.t || []).indexOf(s.tag) >= 0); },
      cols: [
        { h: "Severity", v: function (e) { return e.x.s; }, c: function (e) { return sev(e.x.s); } },
        { h: "Finding", open: 1, v: function (e) { return e.n.toLowerCase(); }, c: function (e) { return e.n; }, after: function (e) { return e.x.d ? el("span", "ttl", e.x.d) : null; } },
        { h: "Category", cls: "opt", v: function (e) { return label(e.x.k); } },
        { h: "Confidence", cls: "opt3", down: 1, v: function (e) { return CONF.indexOf(e.x.c); }, c: function (e) { return label(e.x.c); } },
        { h: "Domains", num: 1, down: 1, cls: "opt", v: function (e) { return e.o; } }
      ].concat(counts().slice(1)),
      about: function (e, box) {
        var x = e.x;
        box.append(el("div", "acts", sev(x.s), el("span", "", label(x.k)), el("span", "", "Confidence: " + x.c)));
        if (x.d) box.append(el("h3", "", "What it means"), el("p", "", x.d));
        if (x.x) box.append(el("h3", "", "What to do next"), el("p", "", x.x));
        box.append(el("h3", "", "Where it was found"));
      },
      more: function (e, box) {
        var t = el("span");
        (e.x.t || []).forEach(function (v, i) { t.append(i ? ", " : "", link(query("urls", { tag: v }), v)); });
        box.append(facts([["Tags", e.x.t ? t : ""], ["Rule", el("code", "", e.x.i)], ["References", (e.x.r || []).join(" ")]]));
      }
    });

    entities("domains", {
      noun: "domain", find: "Search these domains", hint: "Domain name", sort: 1, args: function (e) { return { domain: e.n }; },
      list: function () { return named(group(everything(), col.ROOT.length, by("root")), function (k) { return col.ROOT[k] || "(none)"; }); },
      cols: [{ h: "Domain", cls: "addr", open: 1, v: function (e) { return e.n; } }, counts()[0],
        { h: "Top score", num: 1, down: 1, cls: "opt", v: function (e) { return e.p; }, c: function (e) { return score(e.p); } }].concat(counts().slice(1))
    });

    function techs(service) {
      return function () {
        return group(everything(), data.techs.length, byTech).filter(function (e) { return !service || data.techs[e.at].s; }).map(function (e) {
          var t = data.techs[e.at];
          e.n = t.n;
          e.key = t.i;
          e.k = t.k;
          e.text = (t.n + " " + label(t.k) + " " + versions(e.at).map(function (v) { return v[0]; }).join(" ")).toLowerCase();
          return e;
        });
      };
    }
    function techView(id, noun, find, service) {
      entities(id, {
        noun: noun, find: find, hint: "Name, category or version", sort: 5, not: "tech", list: techs(service), args: function (e) { return { tech: e.key }; },
        none: "The scan names none. httpx adds technologies with -td.",
        picks: [{ key: "cat", name: "Category", options: options(data.techs.filter(function (t) { return !service || t.s; }).map(function (t) { return t.k; })) }],
        match: function (e, s) { return !s.cat || e.k === s.cat; },
        cols: [{ h: label(noun), cls: "addr", open: 1, v: function (e) { return e.n.toLowerCase(); }, c: function (e) { return e.n; } },
          { h: "Category", cls: "opt", v: function (e) { return label(e.k); } },
          { h: "Versions seen", cls: "opt3", c: function (e) { return brief(versions(e.at)); } }].concat(counts()),
        about: function (e, box) { box.append(el("p", "ttl", label(e.k))); },
        more: function (e, box) { seenAs(box, "Versions", versions(e.at), function (v) { return { tech: e.key, version: v }; }); }
      });
    }
    function seenAs(box, title, list, args) {
      if (!list.length) return;
      box.append(el("h3", "", title + " (" + number.format(list.length) + ")"), tally(list.slice(0, 50).map(function (x) { return [x[0], query("urls", args(x[0])), x[1]]; })));
      if (list.length > 50) box.append(el("p", "sub", "The 50 most used are listed."));
    }
    techView("technologies", "technology", "Search these technologies", false);
    techView("services", "service", "Search these services", true);

    entities("servers", {
      noun: "web server", find: "Search these web servers", hint: "Name or version", sort: 4, args: function (e) { return { server: e.n }; },
      none: "The scan has no Server headers. httpx adds them with -web-server.",
      list: function () {
        var l = named(group(everything(), data.products.length, byProduct), function (k) { return data.products[k]; });
        l.forEach(function (e) { e.text += " " + headers(e.at).map(function (v) { return v[0]; }).join(" ").toLowerCase(); });
        return l;
      },
      cols: [{ h: "Web server", cls: "addr", open: 1, v: function (e) { return e.n.toLowerCase(); }, c: function (e) { return e.n; } },
        { h: "Server headers", cls: "opt", c: function (e) { return brief(headers(e.at)); } }].concat(counts()),
      more: function (e, box) { seenAs(box, "Server headers", headers(e.at), function (v) { return { header: v }; }); }
    });

    entities("ports", {
      noun: "port", find: "Search these ports", hint: "Number or service", sort: 4, not: "port", args: function (e) { return { port: e.key }; },
      none: "The scan names no ports.",
      list: function () {
        return group(everything(), data.ports.length, byPort).map(function (e) {
          var x = e.x = data.ports[e.at];
          e.n = (x.n + " " + (x.s || "")).trim();
          e.key = portKey(x);
          e.text = [e.n, x.v, x.d].join(" ").toLowerCase();
          return e;
        });
      },
      cols: [{ h: "Port", open: 1, v: function (e) { return +e.x.n || 0; }, c: function (e) { return e.n; } },
        { h: "Usual service", cls: "opt", v: function (e) { return e.x.v || ""; }, c: function (e) { return el("span", "", e.x.v || "\u2013", e.x.i ? " " : null, e.x.i ? el("span", "flag", "worth a look") : null); } }].concat(counts()),
      about: function (e, box) { if (e.x.v) box.append(el("p", "", "Usually used for " + e.x.v + "." + (e.x.d ? " " + e.x.d : ""))); }
    });

    entities("ips", {
      noun: "IP address", find: "Search these IP addresses", hint: "Address, CDN or cloud", sort: 4, args: function (e) { return { ip: e.n }; },
      none: "The scan has no IP addresses. httpx adds them with -ip.",
      list: function () {
        var l = named(group(everything(), col.IP.length, byIP), function (k) { return col.IP[k]; });
        l.forEach(function (e) { e.c = text("cdn", e.first); if (e.c) e.text += " " + e.c.toLowerCase(); });
        return l;
      },
      cols: [{ h: "IP address", cls: "addr", open: 1, v: function (e) { return rank("IP")[e.at]; }, c: function (e) { return e.n; } },
        { h: "CDN or cloud", cls: "opt", v: function (e) { return e.c || ""; }, c: function (e) { return e.c || "\u2013"; } }].concat(counts())
    });
  }

  // ---- Search everywhere ----
  function searchAll(q) {
    var box = $("t-search"), list = words(q), any = false;
    box.replaceChildren();
    if (!list.length) { box.append(el("p", "empty", "Type in the search field of the menu.")); return; }
    function part(id, title, n, items) {
      if (!n) return;
      any = true;
      var s = el("div", "", el("h2", "", title + " (" + number.format(n) + ")"), items);
      if (n > 6) s.append(link(query(id, { q: q }), "Show all " + number.format(n), "go"));
      box.append(s);
    }
    var urls = select({ q: q }).rows;
    ["findings", "technologies", "servers", "ports", "domains", "subdomains", "ips"].forEach(function (id) {
      var got = views[id].conf.list().filter(function (e) { return has(e.text, list); });
      var best = sorted(got, function (e) { return id === "findings" ? 5 - e.x.s : e.u; }, true).slice(0, 6);
      part(id, document.querySelector("#nav a[href='#" + id + "'] b").textContent, got.length, tally(best.map(function (e) { return [e.n, query(id, { open: e.key }), e.u, id === "findings" ? e.x.s : undefined]; })));
    });
    var ul = el("ul", "egs");
    urls.slice(0, 6).forEach(function (r) {
      ul.append(el("li", "", score(col.score[r]), el("div", "addr", link(query("urls", { q: q, open: r }), addr(url(r))), text("title", r) ? el("span", "ttl", text("title", r)) : null)));
    });
    part("urls", "URLs", urls.length, ul);
    if (!any) box.append(el("p", "empty", "Nothing in this scan matches."));
    say(any ? some(urls.length, "URL") + " found" : "Nothing found");
  }
  var typed = 0;
  function searchNow() {
    clearTimeout(typed);
    var q = everywhere.value.trim(), h = query("search", { q: q });
    if (now === "search") { try { history.replaceState(null, "", h); } catch (x) { /* still shown */ } go(true); } else if (q) location.hash = h;
  }
  everywhere.addEventListener("input", function () { clearTimeout(typed); typed = setTimeout(searchNow, 300); });
  everywhere.addEventListener("keydown", function (e) { if (e.key !== "Enter") return; searchNow(); menu(false); $("h-" + now).focus({ preventScroll: true }); });

  // ---- Page ----
  function menu(on) {
    document.querySelector(".side").classList.toggle("shown", on);
    $("menu").setAttribute("aria-expanded", on);
  }
  $("menu").addEventListener("click", function () { menu($("menu").getAttribute("aria-expanded") !== "true"); });
  var small = matchMedia("(max-width:900px)"), night = matchMedia("(prefers-color-scheme: dark)");
  function narrow() { $("menu").hidden = !small.matches; }
  small.addEventListener("change", narrow);
  narrow();
  $("tools").hidden = $("find").hidden = false;
  function isDark() { return (root.dataset.theme || (night.matches ? "dark" : "light")) === "dark"; }
  function look() {
    if (prefs.theme) root.dataset.theme = prefs.theme;
    if (prefs.dense) root.dataset.dense = ""; else delete root.dataset.dense;
    $("dense").setAttribute("aria-pressed", !!prefs.dense);
    $("theme").textContent = isDark() ? "Light theme" : "Dark theme";
  }
  $("theme").addEventListener("click", function () { prefs.theme = isDark() ? "light" : "dark"; store("httpxray-view", prefs); look(); });
  $("dense").addEventListener("click", function () { prefs.dense = !prefs.dense; store("httpxray-view", prefs); look(); });
  night.addEventListener("change", look);
  $("print").addEventListener("click", function () { print(); });
  look();
  document.querySelector(".skip").addEventListener("click", function (e) {
    e.preventDefault(); // stay in the current view
    $("h-" + now).focus();
  });
  document.addEventListener("keydown", function (e) {
    if (e.ctrlKey || e.metaKey || e.altKey) return;
    var typing = /^(INPUT|SELECT|TEXTAREA)$/.test(e.target.tagName) && e.target.type !== "checkbox";
    if (e.key === "Escape" && opened) close(true);
    else if (typing) return;
    else if (e.key === "/") { e.preventDefault(); if (small.matches) menu(true); everywhere.focus(); }
    else if (e.key === "f" && views[now]) { e.preventDefault(); views[now].search.focus(); }
    else if (opened && e.key === "j") opened.step(1);
    else if (opened && e.key === "k") opened.step(-1);
  });
  addEventListener("hashchange", function () { go(false); });
  // Print shows every view, so each list needs its rows.
  addEventListener("beforeprint", function () {
    Object.keys(views).forEach(function (id) { if (id !== now) views[id].show({}); });
  });
  try { history.scrollRestoration = "manual"; } catch (x) { /* only comfort */ }
  go(true);
  load().then(function () { build(); go(true); }).catch(function (x) {
    $("loading").hidden = false;
    $("loading").textContent = "This browser could not open the results (" + x.message + "). The report needs a browser from 2023 or later.";
  });
})();
