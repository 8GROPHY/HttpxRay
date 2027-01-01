"use strict";
(function () {
  // Every string below may come from a scanned site. It is only ever added to
  // the page as text, never as markup.
  var data = JSON.parse(document.getElementById("data").textContent);
  var SEV = ["critical", "high", "medium", "low", "info"];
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
    s = s.replace(/[-_]/g, " "); return s.charAt(0).toUpperCase() + s.slice(1); }
  function sev(i) { return el("span", "sev", el("i", "sev-" + SEV[i]), label(SEV[i])); }
  function copier(name, text) {
    return function (e) {
      var b = e.currentTarget, content = text();
      function done(ok) { b.textContent = ok ? "Copied" : "Copy failed"; setTimeout(function () { b.textContent = name; }, 1500); }
      function old() {
        var t = el("textarea");
        t.value = content;
        document.body.append(t);
        t.select();
        var ok = false;
        try { ok = document.execCommand("copy"); } catch (x) { /* reported below */ }
        t.remove();
        done(ok);
      }
      if (navigator.clipboard) navigator.clipboard.writeText(content).then(function () { done(true); }, old);
      else old();
    };
  }
  function copy(text) { return button("small", "Copy", copier("Copy", function () { return text; })); }

  // grid is a table with sorting, paging and rows that open.
  // Columns: h heading, v value to sort by, c cell content (default v), num.
  function grid(root, rows, cols, opt) {
    if (!root) return null;
    var size = opt.size || 15, page = 0, by = -1, desc = true, keep = null, open = new Set(), view = rows;
    var head = el("tr"), body = el("tbody"), info = el("span"), q = "";
    info.setAttribute("role", "status");
    cols.forEach(function (c, i) {
      var th = el("th", c.num ? "num" : "");
      th.scope = "col";
      if (c.v) th.append(button("", c.h, function () {
        if (by === i) desc = !desc; else { by = i; desc = !!c.num; }
        page = 0;
        update();
      })); else th.append(c.h);
      head.append(th);
    });
    var prev = button("small", "Previous", function () { page--; draw(); });
    var next = button("small", "Next", function () { page++; draw(); });
    if (opt.text) {
      var input = el("input");
      input.type = "search";
      input.autocomplete = "off";
      input.addEventListener("input", function () { q = input.value.trim().toLowerCase(); page = 0; update(); });
      root.append(el("label", "find", "Search", input));
    }
    root.append(el("div", "body", el("table", "", el("thead", "", head), body)), el("div", "pager", info, prev, next));

    function update() {
      view = rows.filter(function (r) {
        return (!keep || keep(r)) && (!q || opt.text(r).toLowerCase().indexOf(q) >= 0);
      });
      if (by >= 0) {
        var v = cols[by].v, d = desc ? -1 : 1;
        view.sort(function (a, b) {
          var x = v(a), y = v(b);
          return x === y ? 0 : (typeof x === "string" ? x.localeCompare(y) : x - y) * d;
        });
      }
      draw();
    }
    function draw() {
      var pages = Math.max(1, Math.ceil(view.length / size));
      page = Math.min(Math.max(page, 0), pages - 1);
      Array.prototype.forEach.call(head.children, function (th, i) {
        if (i === by) th.setAttribute("aria-sort", desc ? "descending" : "ascending"); else th.removeAttribute("aria-sort");
      });
      body.replaceChildren();
      view.slice(page * size, (page + 1) * size).forEach(function (r) {
        var tr = el("tr", "row"), more = null;
        cols.forEach(function (c, i) {
          var content = c.c ? c.c(r) : c.v(r);
          if (typeof content === "number") content = number.format(content);
          if (c.open) {
            content = button("link open", content, function (e) {
              var b = e.currentTarget, show = !more;
              if (show) tr.after(more = detail(r)); else { more.remove(); more = null; }
              if (show) open.add(r); else open.delete(r);
              b.setAttribute("aria-expanded", show);
            });
            content.setAttribute("aria-expanded", open.has(r));
          }
          tr.append(el("td", (c.num ? "num " : "") + (c.cls || ""), content, c.after ? c.after(r) : null));
        });
        body.append(tr);
        if (open.has(r)) body.append(more = detail(r));
      });
      if (!view.length) {
        var td = el("td", "empty", "Nothing matches.");
        td.colSpan = cols.length;
        body.append(el("tr", "", td));
      }
      info.textContent = view.length ? number.format(page * size + 1) + " to " + number.format(Math.min(view.length, (page + 1) * size)) +
        " of " + number.format(view.length) + (view.length < rows.length ? " (" + number.format(rows.length) + " in total)" : "") : "";
      prev.hidden = next.hidden = pages < 2;
      prev.disabled = page === 0;
      next.disabled = page === pages - 1;
    }
    function detail(r) {
      var td = el("td", "", opt.detail(r));
      td.colSpan = cols.length;
      return el("tr", "more", td);
    }
    update();
    return { filter: function (f) { keep = f; page = 0; update(); }, shown: function () { return view; } };
  }
  function facts(list) {
    var dl = el("dl");
    list.forEach(function (x) { if (x[1]) dl.append(el("dt", "", x[0]), el("dd", "", x[1])); });
    return dl;
  }

  // Marks for checked assets. The browser keeps short hashes of address and
  // rules, so a new finding makes an asset unchecked again. Without storage the
  // marks last until the page closes.
  var KEY = "httpxray-checked", checked = new Set();
  function load() {
    try { checked = new Set(JSON.parse(localStorage.getItem(KEY)) || []); } catch (x) { /* keep what is known */ }
  }
  load();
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
  function progress() {
    var n = data.assets.filter(isChecked).length;
    $("progress").hidden = !n;
    $("progress").textContent = number.format(n) + " of " + number.format(data.assets.length) + " assets checked.";
  }
  function checkbox(a) {
    var box = el("input");
    box.type = "checkbox";
    box.checked = isChecked(a);
    box.setAttribute("aria-label", "Checked: " + a.u);
    box.addEventListener("change", function () {
      load(); // another report may have added marks
      if (box.checked) checked.add(mark(a)); else checked.delete(mark(a));
      try { localStorage.setItem(KEY, JSON.stringify(Array.from(checked))); } catch (x) { /* not stored */ }
      progress();
    });
    return box;
  }
  function badge(text) { return text ? el("span", "flag new", text) : null; }

  // Assets and their filters.
  var only = { domain: "", rule: -1 };
  function worst(a) { return a.f.reduce(function (m, f) { return Math.min(m, data.rules[f.r].s); }, 4); }
  function haystack(a) {
    if (!a.hay) a.hay = [a.u, a.t, a.w, a.i, a.c, a.l, (a.g || []).join(" ")].concat(a.f.map(function (f) {
      return data.rules[f.r].n + " " + data.rules[f.r].i + " " + (f.e || "");
    })).join("\n").toLowerCase();
    return a.hay;
  }
  var assets = grid($("t-assets"), data.assets, [
    { h: "Score", num: 1, v: function (a) { return a.p; }, c: function (a) { return el("b", "", String(a.p)); } },
    { h: "Severity", v: function (a) { return worst(a); }, c: function (a) { return sev(worst(a)); } },
    { h: "Asset", cls: "url", open: 1, v: function (a) { return a.u; }, after: function (a) {
      var box = document.createDocumentFragment();
      if (a.b) box.append(" ", badge(a.b));
      if (a.t) box.append(el("small", "", a.t));
      return box;
    } },
    { h: "Status", num: 1, v: function (a) { return a.s; }, c: function (a) { return a.s ? String(a.s) : ""; } },
    { h: "Findings", v: function (a) { return a.f.length; }, c: function (a) {
      var names = a.f.slice(0, 3).map(function (f) { return data.rules[f.r].n; }).join("; ");
      return names + (a.f.length > 3 ? "; and " + (a.f.length - 3) + " more" : "");
    } },
    { h: "Checked", v: function (a) { return isChecked(a) ? 1 : 0; }, c: checkbox }
  ], { size: 25, detail: function (a) {
    var box = el("div");
    box.append(facts([["Address", el("span", "", a.u + " ", copy(a.u))], ["Kind", label(a.k)], ["Redirects to", a.l], ["Server", a.w], ["IP address", a.i],
      ["CDN or cloud", a.c], ["Technologies", (a.g || []).join(", ")]]));
    a.f.forEach(function (f) {
      var r = data.rules[f.r], hit = el("div", "hit", sev(r.s), " ", el("b", "", r.n), " ", el("small", "in", label(r.k) + ", " + r.c), " ", badge(f.n ? "new" : ""));
      if (f.e) hit.append(el("p", "", el("small", "in", f.f + ": "), el("code", "", f.e)));
      if (r.x) hit.append(el("p", "", "Next: " + r.x));
      box.append(hit);
    });
    return box;
  } });
  function chips() {
    var list = [];
    if (only.domain) list.push(["Domain: " + only.domain, function () { only.domain = ""; }]);
    if (only.rule >= 0) list.push(["Rule: " + data.rules[only.rule].n, function () { only.rule = -1; }]);
    $("chips").replaceChildren.apply($("chips"), list.map(function (x) {
      var b = button("small", x[0] + " \u00d7", function () { x[1](); apply(); });
      b.setAttribute("aria-label", "Remove filter " + x[0]);
      return b;
    }));
  }
  function apply() {
    var q = $("f-q").value.trim().toLowerCase(), s = SEV.indexOf($("f-sev").value), k = $("f-cat").value, st = $("f-st").value, show = $("f-show").value;
    chips();
    assets.filter(function (a) {
      if (show === "done" && !isChecked(a) || show === "todo" && isChecked(a)) return false;
      if (only.domain && a.d !== only.domain) return false;
      if (st && (a.s ? String(a.s).charAt(0) : "0") !== st) return false;
      // One finding has to meet all conditions on findings.
      if ((s >= 0 || k || only.rule >= 0 || show === "new") && !a.f.some(function (f) {
        var r = data.rules[f.r];
        return (s < 0 || r.s === s) && (!k || r.k === k) && (only.rule < 0 || f.r === only.rule) && (show !== "new" || f.n);
      })) return false;
      return !q || haystack(a).indexOf(q) >= 0;
    });
  }
  function show(domain, rule) {
    only.domain = domain;
    only.rule = rule;
    ["f-q", "f-sev", "f-cat", "f-st", "f-show"].forEach(function (id) { $(id).value = ""; });
    apply();
    $("assets").scrollIntoView();
  }
  var wait = 0;
  $("f-q").addEventListener("input", function () { clearTimeout(wait); wait = setTimeout(apply, 120); });
  ["f-sev", "f-cat", "f-st", "f-show"].forEach(function (id) { $(id).addEventListener("change", apply); });
  $("filters").hidden = !data.assets.length;
  $("copy-all").addEventListener("click", copier("Copy all shown addresses", function () {
    return assets.shown().map(function (a) { return a.u; }).join("\n");
  }));
  progress();

  grid($("t-changes"), data.changes || [], [
    { h: "Change", v: function (c) { return c.k; }, c: function (c) { return label(c.k); } },
    { h: "Asset", cls: "url", v: function (c) { return c.u; }, after: function (c) { return c.t ? el("small", "", c.t) : null; } },
    { h: "Status", num: 1, v: function (c) { return c.s; }, c: function (c) { return c.s ? String(c.s) : ""; } },
    { h: "Before", cls: "url", v: function (c) { return c.w || ""; } },
    { h: "Score", num: 1, v: function (c) { return c.p; }, c: function (c) { return c.p ? String(c.p) : "\u2013"; } }
  ], { text: function (c) { return c.k + " " + c.u + " " + (c.t || "") + " " + (c.w || ""); } });

  grid($("t-rules"), data.rules.map(function (r, i) { r.at = i; return r; }), [
    { h: "Severity", v: function (r) { return r.s; }, c: function (r) { return sev(r.s); } },
    { h: "Rule", open: 1, v: function (r) { return r.n; } },
    { h: "Category", v: function (r) { return r.k; }, c: function (r) { return label(r.k); } },
    { h: "Confidence", v: function (r) { return ["tentative", "firm", "certain"].indexOf(r.c); }, c: function (r) { return label(r.c); } },
    { h: "Domains", num: 1, v: function (r) { return r.o; } },
    { h: "Assets", num: 1, v: function (r) { return r.a; } }
  ], { text: function (r) { return r.n + " " + r.i + " " + r.k; }, detail: function (r) {
    return el("div", "", facts([["Rule", r.i], ["Meaning", r.d], ["Next step", r.x], ["References", (r.r || []).join(" ")]]),
      button("small", "Show its assets", function () { show("", r.at); }));
  } });

  grid($("t-targets"), data.targets, [
    { h: "Domain", cls: "url", v: function (t) { return t.d; }, c: function (t) {
      return t.f ? button("link", t.d, function () { show(t.d, -1); }) : t.d;
    } },
    { h: "Hosts", num: 1, v: function (t) { return t.h; } },
    { h: "Assets", num: 1, v: function (t) { return t.a; } },
    { h: "Live", num: 1, v: function (t) { return t.l; } },
    { h: "Responses", c: function (t) {
      var mix = el("div", "mix"), names = ["no response", "1xx", "2xx", "3xx", "4xx", "5xx"], words = [];
      [2, 3, 4, 5, 1, 0].forEach(function (d) {
        if (!t.s[d]) return;
        var i = el("i", d ? "st-" + d : "none");
        i.style.flexGrow = t.s[d];
        mix.append(i);
        words.push(number.format(t.s[d]) + " " + names[d]);
      });
      mix.setAttribute("role", "img");
      mix.setAttribute("aria-label", words.join(", "));
      mix.dataset.tip = words.join(", ");
      return mix;
    } },
    { h: "With findings", num: 1, v: function (t) { return t.f; } }
  ].concat(SEV.map(function (name, i) {
    return { h: label(name), num: 1, v: function (t) { return t.v[i]; }, c: function (t) { return t.v[i] || "\u2013"; } };
  }), [{ h: "Top score", num: 1, v: function (t) { return t.p; }, c: function (t) { return t.p || "\u2013"; } }]),
  { text: function (t) { return t.d; } });

  grid($("t-techs"), data.techs, [
    { h: "Technology", cls: "url", v: function (t) { return t.n; } },
    { h: "Category", v: function (t) { return t.k; }, c: function (t) { return label(t.k); } },
    { h: "Assets", num: 1, v: function (t) { return t.a; } },
    { h: "Hosts", num: 1, v: function (t) { return t.h; } },
    { h: "Domains", num: 1, v: function (t) { return t.o; } },
    { h: "Versions seen", c: function (t) { return t.v; } }
  ], { text: function (t) { return t.n + " " + t.k + " " + (t.v || ""); } });

  // Chart details on hover and keyboard focus.
  var tip = $("tip");
  function tipFor(e) { return e.target.closest ? e.target.closest("[data-tip]") : null; }
  function place(x, y) {
    tip.style.left = Math.max(8, Math.min(x + 14, innerWidth - tip.offsetWidth - 8)) + "px";
    tip.style.top = (y + 18 + tip.offsetHeight > innerHeight ? y - tip.offsetHeight - 10 : y + 18) + "px";
  }
  document.addEventListener("pointermove", function (e) {
    var t = tipFor(e);
    tip.hidden = !t;
    if (t) { tip.textContent = t.dataset.tip; place(e.clientX, e.clientY); }
  });
  document.addEventListener("focusin", function (e) {
    var t = tipFor(e);
    tip.hidden = !t;
    if (t) { var b = t.getBoundingClientRect(); tip.textContent = t.dataset.tip; place(b.left, b.bottom - 14); }
  });
  ["focusout", "scroll"].forEach(function (n) { document.addEventListener(n, function () { tip.hidden = true; }, { passive: true }); });

  var root = document.documentElement, dark = matchMedia("(prefers-color-scheme: dark)");
  $("theme").hidden = $("print").hidden = false;
  $("theme").addEventListener("click", function () {
    var now = root.dataset.theme || (dark.matches ? "dark" : "light");
    root.dataset.theme = now === "dark" ? "light" : "dark";
  });
  $("print").addEventListener("click", function () { print(); });

  var links = Array.prototype.slice.call(document.querySelectorAll("nav a"));
  function here() {
    var on = links[0];
    links.forEach(function (a) { if (document.querySelector(a.getAttribute("href")).getBoundingClientRect().top < 120) on = a; });
    if (innerHeight + scrollY >= root.scrollHeight - 2) on = links[links.length - 1];
    links.forEach(function (a) { a.classList.toggle("on", a === on); });
  }
  addEventListener("scroll", here, { passive: true });
  here();
})();
