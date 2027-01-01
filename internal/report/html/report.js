"use strict";
(function () {
  // Every string below may come from a scanned site. It is only ever added to
  // the page as text, never as markup.
  var root = document.documentElement;
  root.classList.add("js");
  var data = JSON.parse(document.getElementById("data").textContent);
  var SEV = ["critical", "high", "medium", "low", "info"], ANY = 32;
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
  var PLURAL = { address: "addresses", technology: "technologies" };
  function some(n, noun) { return number.format(n) + " " + (n === 1 ? noun : PLURAL[noun] || noun + "s"); }
  function sev(i) { return el("span", "sev sev-" + SEV[i], el("i"), label(SEV[i])); }
  function score(n) { return el("span", n >= 70 ? "score top" : "score", String(n)); }
  function flag(text) { return text ? el("span", "flag new", text) : null; }
  function link(hash, text, cls) {
    var a = el("a", cls, text);
    a.href = hash;
    return a;
  }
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

  // Marks are short hashes of address and rules, so a new finding makes an
  // asset unchecked again.
  var KEY = "httpxray-checked", checked = new Set(stored(KEY) || []);
  function mark(a) {
    if (!a.id) {
      var s = a.u + "\n" + a.f.map(function (f) { return data.rules[f.r].i; }).sort().join(), x = 0xdeadbeef, y = 0x41c6ce57;
      for (var i = 0; i < s.length; i++) {
        var c = s.charCodeAt(i);
        x = Math.imul(x ^ c, 2654435761);
        y = Math.imul(y ^ c, 1597334677);
      }
      a.id = (x >>> 0).toString(36) + (y >>> 0).toString(36);
    }
    return a.id;
  }
  function isChecked(a) { return checked.has(mark(a)); }
  function checkbox(a, after) {
    var box = el("input");
    box.type = "checkbox";
    box.checked = isChecked(a);
    box.addEventListener("change", function () {
      checked = new Set(stored(KEY) || checked); // another report may have added marks
      if (box.checked) checked.add(mark(a)); else checked.delete(mark(a));
      store(KEY, Array.from(checked));
      after();
    });
    return box;
  }

  // ---- Views ----
  // The address holds the view and its filters: #assets?sev=high&q=login
  var views = {}, now = "", panel = $("panel"), opened = null;

  function read() {
    var h = location.hash.slice(1), at = h.indexOf("?"), id = at < 0 ? h : h.slice(0, at);
    return { id: $(id) && $(id).tagName === "SECTION" ? id : "overview", args: new URLSearchParams(at < 0 ? "" : h.slice(at + 1)) };
  }
  function write(id, state) {
    var p = new URLSearchParams();
    Object.keys(state).forEach(function (k) { if (state[k]) p.set(k, state[k]); });
    var h = "#" + id + (p.toString() ? "?" + p : "");
    try { history.replaceState(null, "", h); } catch (x) { /* the filters still work */ }
  }
  function go(first) {
    var r = read(), moved = now !== r.id;
    close(false);
    now = r.id;
    document.querySelectorAll("main > section").forEach(function (s) { s.classList.toggle("now", s.id === now); });
    document.querySelectorAll("#nav a").forEach(function (a) {
      if (a.hash === "#" + now) a.setAttribute("aria-current", "page"); else a.removeAttribute("aria-current");
    });
    menu(false);
    if (!first) scrollTo(0, 0);
    if (!first && moved) $("h-" + now).focus({ preventScroll: true });
    if (views[now]) views[now].show(r.args);
  }

  // view is a list with search, filters, sorting, pages and details.
  // conf.match returns the severities of a row that meet the filters as bits,
  // ANY if the row has none, or 0 to hide it.
  function view(id, conf) {
    var box = $("t-" + id);
    if (!box) return;
    var state = {}, list = conf.rows, page = 0, size = prefs.size || 25, wait = 0, at = -1, shown = [];
    var cols = conf.cols, bar = el("div", "bar"), pills = el("div", "sevs"), count = el("div", "count"), head = el("tr"), body = el("tbody"), pager = el("div", "pager");

    var search = el("input");
    search.type = "search";
    search.autocomplete = "off";
    search.spellcheck = false;
    search.placeholder = conf.hint;
    search.addEventListener("input", function () { clearTimeout(wait); wait = setTimeout(function () { set("q", search.value.trim()); }, 150); });
    bar.append(el("label", "", "Search", search));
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
    var pill = conf.sevs ? SEV.map(function (name, i) {
      var n = el("span"), b = button("pill", sev(i), function () {
        var on = (state.sev || "").split(",").filter(Boolean), k = on.indexOf(name);
        if (k < 0) on.push(name); else on.splice(k, 1);
        set("sev", on.join());
      });
      b.append(n);
      pills.append(b);
      return { button: b, count: n };
    }) : [];

    cols.forEach(function (c, i) {
      var th = el("th", (c.num ? "num " : "") + (c.cls || ""));
      th.scope = "col";
      if (c.v) th.append(button("", c.h, function () {
        sortBy(i, current()[0] === i ? !current()[1] : !!c.down);
      })); else th.append(c.h);
      head.append(th);
    });
    box.append(bar);
    if (conf.sevs) box.append(pills);
    box.append(count, el("table", conf.panel ? "" : "fixed", el("thead", "", head), body), pager);

    function current() {
      var m = /^(\d+)(d?)$/.exec(state.sort || "");
      return m && cols[m[1]] && cols[m[1]].v ? [+m[1], !!m[2]] : [conf.sort, !!cols[conf.sort].down];
    }
    function sortBy(i, down) { set("sort", i === conf.sort && down === !!cols[i].down ? "" : i + (down ? "d" : "")); }
    function set(k, v) {
      state[k] = v;
      page = 0;
      write(id, state);
      update();
    }
    function update() {
      var want = (state.sev || "").split(",").reduce(function (m, s) { return SEV.indexOf(s) < 0 ? m : m | 1 << SEV.indexOf(s); }, 0);
      var q = (state.q || "").toLowerCase(), per = [0, 0, 0, 0, 0], by = current();
      var words = q.split(/\s+/).filter(Boolean);
      list = conf.rows.filter(function (r) {
        var bits = conf.match ? conf.match(r, state) : ANY;
        if (!bits) return false;
        if (words.length) {
          if (!r.hay) r.hay = conf.text(r).toLowerCase();
          if (!words.every(function (w) { return r.hay.indexOf(w) >= 0; })) return false;
        }
        for (var i = 0; i < 5; i++) if (bits & 1 << i) per[i]++;
        return !want || bits & want;
      });
      if (state.sort) {
        var v = cols[by[0]].v, d = by[1] ? -1 : 1;
        list = list.map(function (r) { return [v(r), r]; }).sort(function (a, b) {
          return a[0] === b[0] ? 0 : (a[0] < b[0] ? -1 : 1) * d;
        }).map(function (x) { return x[1]; });
      }
      if (document.activeElement !== search) search.value = state.q || "";
      picks.forEach(function (p) { p.select.value = state[p.key] || ""; });
      sorter.value = by[0];
      pill.forEach(function (p, i) {
        p.count.textContent = number.format(per[i]);
        p.button.setAttribute("aria-pressed", !!(want & 1 << i));
      });
      Array.prototype.forEach.call(head.children, function (th, i) {
        if (i === by[0]) th.setAttribute("aria-sort", by[1] ? "descending" : "ascending"); else th.removeAttribute("aria-sort");
      });
      draw();
    }
    function summary() {
      var text = list.length === conf.rows.length ? some(list.length, conf.noun) : number.format(list.length) + " of " + some(conf.rows.length, conf.noun);
      if (conf.extra) text += conf.extra();
      count.replaceChildren(el("span", "", text));
      (conf.chips || []).forEach(function (c) {
        if (!state[c.key]) return;
        var b = button("pill", c.name(state[c.key]) + " \u00d7", function () { set(c.key, ""); });
        b.setAttribute("aria-label", "Remove filter: " + c.name(state[c.key]));
        count.append(b);
      });
      if (Object.keys(state).some(function (k) { return k !== "sort" && state[k]; })) {
        count.append(button("btn", "Clear filters", function () {
          var keep = state.sort;
          state = { sort: keep };
          search.value = "";
          page = 0;
          write(id, state);
          update();
          search.focus();
        }));
      }
      if (conf.copy && list.length) count.append(copier("Copy " + some(list.length, conf.copy), "btn", function () {
        return list.map(function (r) { return r.u || r.d; }).join("\n");
      }));
      say(text);
    }
    function draw() {
      var pages = Math.max(1, Math.ceil(list.length / size));
      page = Math.min(Math.max(page, 0), pages - 1);
      summary();
      shown = list.slice(page * size, (page + 1) * size).map(function (r, i) {
        var tr = el("tr"), n = page * size + i;
        cols.forEach(function (c) {
          var content = c.c ? c.c(r) : c.v(r);
          if (typeof content === "number") content = number.format(content);
          if (c.open && conf.panel) {
            content = button("open " + (c.cls || ""), content, function () { open(n); });
            content.setAttribute("aria-haspopup", "dialog");
          }
          tr.append(el("td", (c.num ? "num " : "") + (c.cls || ""), content, c.after ? c.after(r) : null));
        });
        if (conf.done) tr.classList.toggle("done", conf.done(r));
        if (conf.panel) tr.addEventListener("click", function (e) {
          if (!e.target.closest("button,a,input") && !String(getSelection())) open(n);
        });
        return tr;
      });
      body.replaceChildren.apply(body, shown);
      if (!list.length) {
        var td = el("td", "empty", "Nothing matches these filters.");
        td.colSpan = cols.length;
        body.append(el("tr", "", td));
      }
      if (list.length > 25) paging(pages); else pager.replaceChildren();
      highlight();
    }
    function turn(to) {
      page = to;
      draw();
      box.scrollIntoView();
    }
    function paging(pages) {
      var prev = button("btn", "Previous", function () { turn(page - 1); }), next = button("btn", "Next", function () { turn(page + 1); });
      prev.disabled = page === 0;
      next.disabled = page === pages - 1;
      var jump = el("input"), per = el("select");
      jump.type = "number";
      jump.min = 1;
      jump.max = pages;
      jump.value = page + 1;
      jump.addEventListener("change", function () { turn((parseInt(jump.value, 10) || 1) - 1); });
      [25, 50, 100, 250].forEach(function (n) { per.append(el("option", "", String(n))); });
      per.value = size;
      per.addEventListener("change", function () {
        page = Math.floor(page * size / per.value);
        size = prefs.size = +per.value;
        store("httpxray-view", prefs);
        turn(page);
      });
      pager.replaceChildren(prev, next, el("label", "", "Page", jump, "of " + number.format(pages)), el("label", "", "Rows per page", per));
    }

    // Details.
    function highlight() {
      shown.forEach(function (tr, i) { tr.classList.toggle("on", opened === me && page * size + i === at); });
    }
    function open(n) {
      var fresh = opened !== me;
      at = n;
      opened = me;
      var r = list[n], title = el("h2", ""), content = el("div", "pb");
      title.id = "p-title";
      title.tabIndex = -1;
      var prev = button("btn", "Previous", function () { step(-1); }), next = button("btn", "Next", function () { step(1); });
      prev.disabled = n === 0;
      next.disabled = n === list.length - 1;
      content.append(title);
      conf.panel(r, title, content, function () { var tr = shown[at - page * size]; if (tr && conf.redraw) conf.redraw(tr, r); summary(); });
      var shut = button("btn", "Close", function () { close(true); });
      panel.replaceChildren(el("div", "ph", el("span", "", number.format(n + 1) + " of " + number.format(list.length)), prev, next, shut), content);
      panel.hidden = false;
      root.classList.add("paned");
      highlight();
      title.focus({ preventScroll: true });
      if (fresh && shown[n - page * size]) shown[n - page * size].scrollIntoView({ block: "nearest" });
    }
    function step(d) {
      var n = at + d;
      if (n < 0 || n >= list.length) return;
      if (Math.floor(n / size) !== page) { page = Math.floor(n / size); draw(); }
      open(n);
      shown[n - page * size].scrollIntoView({ block: "nearest" });
    }
    var me = {
      show: function (args) {
        state = {};
        args.forEach(function (v, k) { state[k] = v; });
        page = 0;
        search.value = state.q || "";
        var first = state.open;
        delete state.open;
        if (first) write(id, state);
        update();
        if (first && list.length) open(0);
      },
      step: step,
      search: search,
      closed: function (back) {
        var tr = shown[at - page * size];
        at = -1;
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

  // ---- Parts of the lists and details ----
  function facts(list) {
    var dl = el("dl", "facts");
    list.forEach(function (x) { if (x[1]) dl.append(el("dt", "", x[0]), el("dd", "", x[1])); });
    return dl;
  }
  function mix(values, classes, names) {
    var box = el("div", "mix"), words = [];
    values.forEach(function (n, i) {
      if (!n) return;
      var p = el("i", classes[i]);
      p.style.flexGrow = n;
      box.append(p);
      words.push(number.format(n) + " " + names[i]);
    });
    box.setAttribute("role", "img");
    box.setAttribute("aria-label", words.join(", ") || "none");
    box.title = words.join(", ");
    return words.length ? box : "";
  }
  function options(rows, key) {
    var seen = {};
    rows.forEach(function (r) { seen[r[key]] = (seen[r[key]] || 0) + 1; });
    return Object.keys(seen).map(function (k) { return [k, label(k) + " (" + number.format(seen[k]) + ")"]; })
      .sort(function (a, b) { return a[1] < b[1] ? -1 : 1; });
  }
  function query(id, args) { return "#" + id + "?" + new URLSearchParams(args); }

  // ---- Issues ----
  var ruleAt = {}, listed = data.rules.map(function () { return []; });
  data.rules.forEach(function (r, i) { ruleAt[r.i] = i; r.at = i; });
  data.assets.forEach(function (a) {
    var seen = {};
    a.f.forEach(function (f) { if (!seen[f.r]) { seen[f.r] = 1; listed[f.r].push(a); } });
    a.v = a.f.reduce(function (m, f) { return Math.min(m, data.rules[f.r].s); }, 4);
    // The main reason first.
    a.f.sort(function (x, y) { return data.rules[x.r].s - data.rules[y.r].s; });
  });
  var CONF = ["tentative", "firm", "certain"];
  function egs(rows) {
    var ul = el("ul", "egs");
    rows.forEach(function (a) {
      ul.append(el("li", "", score(a.p), el("div", "addr", addr(a.u), a.t ? el("span", "ttl", el("br"), a.t) : null)));
    });
    return ul;
  }
  view("issues", {
    rows: data.rules, noun: "issue", sort: 0, sevs: true, hint: "Name, category or meaning",
    picks: [{ key: "cat", name: "Category", options: options(data.rules, "k") }],
    match: function (r, s) { return !s.cat || r.k === s.cat ? 1 << r.s : 0; },
    text: function (r) { return [r.n, r.i, label(r.k), r.d, r.x].join(" "); },
    cols: [
      { h: "Severity", v: function (r) { return r.s; }, c: function (r) { return sev(r.s); } },
      { h: "Issue", open: 1, v: function (r) { return r.n.toLowerCase(); }, c: function (r) { return r.n; }, after: function (r) { return r.d ? el("span", "ttl", r.d) : null; } },
      { h: "Category", cls: "opt", v: function (r) { return label(r.k); } },
      { h: "Confidence", cls: "opt", down: 1, v: function (r) { return CONF.indexOf(r.c); }, c: function (r) { return label(r.c); } },
      { h: "Domains", num: 1, down: 1, cls: "opt2", v: function (r) { return r.o; } },
      { h: "Assets", num: 1, down: 1, v: function (r) { return r.a; } }
    ],
    panel: function (r, title, box) {
      var found = listed[r.at];
      title.append(r.n);
      box.append(el("div", "acts", sev(r.s), el("span", "", label(r.k)), el("span", "", "Confidence: " + r.c)));
      if (r.d) box.append(el("h3", "", "What it means"), el("p", "", r.d));
      if (r.x) box.append(el("h3", "", "What to do next"), el("p", "", r.x));
      box.append(el("h3", "", "Where it was found"), el("p", "", some(r.a, "asset") + " on " + some(r.o, "domain") + (found.length > 5 ? ". The best-scoring ones:" : ".")), egs(found.slice(0, 5)));
      if (found.length) box.append(el("p", "acts", link(query("assets", { rule: r.i }), found.length < r.a ? "Show " + number.format(found.length) + " of its " + some(r.a, "asset") : "Show " + some(found.length, "asset"), "btn main")));
      box.append(facts([["Rule", el("code", "", r.i)], ["References", (r.r || []).join(" ")]]));
    }
  });

  // ---- Assets ----
  function redraw(tr, a) {
    tr.classList.toggle("done", isChecked(a));
    tr.querySelector("input").checked = isChecked(a);
  }
  var anyNew = data.assets.some(function (a) { return a.f.some(function (f) { return f.n; }); });
  view("assets", {
    rows: data.assets, noun: "asset", sort: 0, sevs: true, hint: "Address, title, server, evidence", copy: "address",
    picks: [
      { key: "cat", name: "Category", options: options(data.rules, "k").map(function (o) { return [o[0], label(o[0])]; }) },
      { key: "st", name: "Status", options: [["2", "2xx success"], ["3", "3xx redirect"], ["4", "4xx client error"], ["5", "5xx server error"], ["0", "No response"]] },
      { key: "show", name: "Show", options: (anyNew ? [["new", "With new findings"]] : []).concat([["todo", "Not checked yet"], ["done", "Checked"]]) }
    ],
    chips: [
      { key: "domain", name: function (v) { return "Domain: " + v; } },
      { key: "rule", name: function (v) { return "Issue: " + (v in ruleAt ? data.rules[ruleAt[v]].n : v); } }
    ],
    extra: function () {
      var n = data.assets.filter(isChecked).length;
      return n ? ", " + number.format(n) + " checked" : "";
    },
    match: function (a, s) {
      if (s.show === "done" && !isChecked(a) || s.show === "todo" && isChecked(a)) return 0;
      if (s.domain && a.d !== s.domain) return 0;
      if (s.st && (a.s ? String(a.s).charAt(0) : "0") !== s.st) return 0;
      // One finding has to meet all conditions on findings.
      return a.f.reduce(function (m, f) {
        var r = data.rules[f.r];
        return (!s.cat || r.k === s.cat) && (!s.rule || r.i === s.rule) && (s.show !== "new" || f.n) ? m | 1 << r.s : m;
      }, 0);
    },
    text: function (a) {
      return [a.u, a.t, a.w, a.i, a.c, a.l, (a.g || []).join(" ")].concat(a.f.map(function (f) {
        return data.rules[f.r].n + " " + data.rules[f.r].i + " " + (f.e || "");
      })).join("\n");
    },
    done: isChecked, redraw: redraw,
    cols: [
      { h: "Score", num: 1, down: 1, v: function (a) { return a.p; }, c: function (a) { return score(a.p); } },
      { h: "Address", cls: "addr", open: 1, v: function (a) { return a.u; }, c: function (a) { return addr(a.u); }, after: function (a) {
        return a.b || a.t ? el("span", "ttl", flag(a.b), a.b ? " " : null, a.t) : null;
      } },
      { h: "Severity", cls: "opt2", v: function (a) { return a.v; }, c: function (a) { return sev(a.v); } },
      { h: "Main issue", cls: "opt wide", v: function (a) { return data.rules[a.f[0].r].n; }, c: function (a) {
        return el("span", "", data.rules[a.f[0].r].n, a.f.length > 1 ? el("span", "more", " +" + (a.f.length - 1) + " more") : null);
      } },
      { h: "Status", num: 1, cls: "opt", v: function (a) { return a.s; }, c: function (a) { return a.s ? String(a.s) : "\u2013"; } },
      { h: "Checked", cls: "tick", v: function (a) { return isChecked(a) ? 1 : 0; }, c: function (a) {
        var box = checkbox(a, function () { redraw(box.closest("tr"), a); });
        box.setAttribute("aria-label", "Checked: " + a.u);
        return box;
      } }
    ],
    panel: function (a, title, box, changed) {
      title.append(addr(a.u));
      if (a.t) box.append(el("p", "ttl", a.t));
      box.append(el("div", "acts", copier("Copy address", "btn", function () { return a.u; }), el("label", "", checkbox(a, changed), "Checked"), flag(a.b)));
      box.append(el("h3", "", some(a.f.length, "finding")));
      a.f.forEach(function (f) {
        var r = data.rules[f.r], hit = el("div", "hit", el("h4", "", r.n), el("div", "meta", sev(r.s), el("span", "", label(r.k)), el("span", "", "Confidence: " + r.c), flag(f.n ? "New" : "")));
        if (f.e) hit.append(el("p", "", el("span", "dim", "Found in " + f.f.replace(/_/g, " ") + ": "), el("code", "", f.e)));
        if (r.x) hit.append(el("p", "", r.x));
        box.append(hit);
      });
      box.append(el("h3", "", "About this asset"), facts([["Score", a.p + " of 100"], ["Status", a.s ? String(a.s) : ""], ["Kind", label(a.k)], ["Redirects to", a.l],
        ["Domain", link(query("assets", { domain: a.d }), a.d)], ["Server", a.w], ["IP address", a.i], ["CDN or cloud", a.c], ["Technologies", (a.g || []).join(", ")]]));
    }
  });

  // ---- Domains ----
  var perDomain = {};
  data.assets.forEach(function (a) { perDomain[a.d] = (perDomain[a.d] || 0) + 1; });
  var sevClasses = SEV.map(function (s) { return "sev-" + s; });
  var ST = [["st-2", "2xx success", 2], ["st-3", "3xx redirect", 3], ["st-4", "4xx client error", 4], ["st-5", "5xx server error", 5], ["st-1", "1xx", 1], ["none", "no response", 0]];
  function answers(t) { return ST.map(function (s) { return t.s[s[2]]; }); }
  function total(t) { return t.v.reduce(function (a, b) { return a + b; }, 0); }
  function rank(t) { return -t.at; }
  data.targets.forEach(function (t, i) { t.at = i; });
  view("domains", {
    rows: data.targets, noun: "domain", sort: 1, sevs: true, hint: "Domain name", copy: "domain",
    match: function (t) { return t.v.reduce(function (m, n, i) { return n ? m | 1 << i : m; }, 0) || ANY; },
    text: function (t) { return t.d; },
    cols: [
      { h: "Domain", cls: "addr", open: 1, v: function (t) { return t.d; } },
      { h: "Findings by severity", down: 1, v: rank, c: function (t) { return mix(t.v, sevClasses, SEV) || "None"; } },
      { h: "Critical", num: 1, down: 1, cls: "opt", v: function (t) { return t.v[0]; }, c: function (t) { return t.v[0] || "\u2013"; } },
      { h: "High", num: 1, down: 1, cls: "opt", v: function (t) { return t.v[1]; }, c: function (t) { return t.v[1] || "\u2013"; } },
      { h: "All findings", num: 1, down: 1, cls: "opt2", v: total },
      { h: "Assets", num: 1, down: 1, v: function (t) { return t.a; } },
      { h: "Live", num: 1, down: 1, cls: "opt", v: function (t) { return t.l; } },
      { h: "Top score", num: 1, down: 1, cls: "opt2", v: function (t) { return t.p; }, c: function (t) { return t.p || "\u2013"; } }
    ],
    panel: function (t, title, box) {
      title.append(t.d);
      var n = perDomain[t.d] || 0, acts = el("div", "acts");
      if (n) acts.append(link(query("assets", { domain: t.d }), n < t.f ? "Show " + number.format(n) + " of its " + some(t.f, "asset") + " with findings" : "Show " + some(n, "asset") + " with findings", "btn main"));
      acts.append(copier("Copy domain", "btn", function () { return t.d; }));
      box.append(acts, el("h3", "", "Size"), facts([["Assets", number.format(t.a)], ["Hosts", number.format(t.h)], ["Live pages", number.format(t.l)], ["With findings", number.format(t.f)], ["Top score", t.p ? t.p + " of 100" : ""]]));
      box.append(el("h3", "", "Findings"), mix(t.v, sevClasses, SEV) || el("p", "", "None."));
      if (t.f) box.append(facts(t.v.map(function (x, i) { return [sev(i), number.format(x)]; })));
      box.append(el("h3", "", "How it answered"), mix(answers(t), ST.map(function (s) { return s[0]; }), ST.map(function (s) { return s[1]; })));
      box.append(facts(answers(t).map(function (x, i) { return [ST[i][1].charAt(0).toUpperCase() + ST[i][1].slice(1), x ? number.format(x) : ""]; })));
    }
  });

  // ---- Technology and changes ----
  view("technology", {
    rows: data.techs, noun: "technology", sort: 2, hint: "Name or version",
    picks: [{ key: "cat", name: "Category", options: options(data.techs, "k") }],
    match: function (t, s) { return !s.cat || t.k === s.cat ? ANY : 0; },
    text: function (t) { return t.n + " " + label(t.k) + " " + (t.v || ""); },
    cols: [
      { h: "Technology", cls: "addr", v: function (t) { return t.n.toLowerCase(); }, c: function (t) { return t.n; } },
      { h: "Category", cls: "opt2", v: function (t) { return label(t.k); } },
      { h: "Assets", num: 1, down: 1, v: function (t) { return t.a; } },
      { h: "Domains", num: 1, down: 1, cls: "opt2", v: function (t) { return t.o; } },
      { h: "Versions seen", c: function (t) { return t.v || "\u2013"; } }
    ]
  });
  var changes = data.changes || [];
  view("changes", {
    rows: changes, noun: "change", sort: 3, hint: "Address or title", copy: "address",
    picks: [{ key: "kind", name: "Change", options: options(changes, "k") }],
    match: function (c, s) { return !s.kind || c.k === s.kind ? ANY : 0; },
    text: function (c) { return [c.k, c.u, c.t, c.w].join(" "); },
    cols: [
      { h: "Change", v: function (c) { return c.k; }, c: function (c) { return label(c.k); } },
      { h: "Address", cls: "addr", v: function (c) { return c.u; }, c: function (c) { return addr(c.u); }, after: function (c) { return c.t ? el("span", "ttl", c.t) : null; } },
      { h: "Status", num: 1, v: function (c) { return c.s; }, c: function (c) { return c.s ? String(c.s) : "\u2013"; } },
      { h: "Score", num: 1, down: 1, cls: "opt2", v: function (c) { return c.p; }, c: function (c) { return c.p ? String(c.p) : "\u2013"; } },
      { h: "Before", cls: "addr opt", v: function (c) { return c.w || ""; } }
    ]
  });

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
  $("tools").hidden = false;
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
    else if (e.key === "/" && views[now]) { e.preventDefault(); views[now].search.focus(); }
    else if (opened && e.key === "j") opened.step(1);
    else if (opened && e.key === "k") opened.step(-1);
  });
  addEventListener("hashchange", function () { go(false); });
  // Print shows every view, so each list needs its rows.
  addEventListener("beforeprint", function () {
    Object.keys(views).forEach(function (id) { if (id !== now) views[id].show(new URLSearchParams()); });
  });
  try { history.scrollRestoration = "manual"; } catch (x) { /* only comfort */ }
  go(true);
})();
