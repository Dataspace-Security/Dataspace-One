(function () {
  var NAV = [
    { group: "First steps", items: [
      ["Overview", "/docs/"],
      ["Get started", "/docs/get-started/"],
      ["Sign in and workspaces", "/docs/sign-in/"],
    ]},
    { group: "Product", items: [
      ["Detection and classification", "/docs/detection/"],
      ["Channels", "/docs/channels/"],
      ["AI usage", "/docs/ai/"],
      ["Policies", "/docs/policies/"],
      ["Incidents and risk", "/docs/incidents/"],
      ["Fleet", "/docs/fleet/"],
      ["Compliance and audit", "/docs/compliance/"],
      ["Integrations", "/docs/integrations/"],
      ["Patch management", "/docs/patches/"],
    ]},
    { group: "Run the product", items: [
      ["Platform and licensing", "/docs/platform/"],
      ["Mass deployment", "/docs/deploy/"],
      ["What is not built", "/docs/not-built/"],
    ]},
    { group: "Support", items: [
      ["Sign-in and the code email", "/docs/support/sign-in/"],
      ["A device stopped reporting", "/docs/support/agent/"],
      ["A rollout is not moving", "/docs/support/rollout/"],
      ["SIEM forwarding", "/docs/support/siem/"],
      ["Backup and restore", "/docs/support/backup/"],
    ]},
  ];
  var here = location.pathname.replace(/index\.html$/, "");
  if (!here.endsWith("/")) here += "/";

  function el(tag, cls, text) {
    var n = document.createElement(tag);
    if (cls) n.className = cls;
    if (text) n.textContent = text;
    return n;
  }

  var top = el("header", "dtop");
  var menu = el("button", "menu", "Menu");
  menu.type = "button";
  menu.id = "docs-menu";
  var brand = el("a", "brand");
  brand.href = "/docs/";
  var img = document.createElement("img");
  img.src = "/site-assets/img/logo-white.png";
  img.alt = "";
  img.width = 120;
  img.height = 35;
  brand.appendChild(img);
  brand.appendChild(el("b", "", "Docs"));
  var search = el("label", "dsearch");
  var input = document.createElement("input");
  input.id = "docs-q";
  input.type = "search";
  input.placeholder = "Search docs";
  input.setAttribute("aria-label", "Search docs");
  search.appendChild(input);
  var end = el("div", "end");
  var web = el("a", "btn", "Website");
  web.href = "/";
  var login = el("a", "btn p", "Log in");
  login.href = "/login";
  end.appendChild(web);
  end.appendChild(login);
  top.appendChild(menu);
  top.appendChild(brand);
  top.appendChild(search);
  top.appendChild(end);

  var side = el("aside", "side");
  side.id = "docs-side";
  NAV.forEach(function (g) {
    side.appendChild(el("div", "g", g.group));
    g.items.forEach(function (it) {
      var a = el("a", here === it[1] ? "on" : "", it[0]);
      a.href = it[1];
      side.appendChild(a);
    });
  });

  var app = document.getElementById("docs-app");
  var main = app.querySelector("main");
  var shell = el("div", "shell");
  var toc = el("nav", "toc");
  toc.setAttribute("aria-label", "On this page");
  toc.appendChild(el("p", "", "On this page"));
  main.querySelectorAll("h2, h3").forEach(function (h) {
    if (!h.id) {
      h.id = h.textContent.toLowerCase().replace(/[^a-z0-9]+/g, "-").replace(/^-|-$/g, "");
    }
    var a = el("a", h.tagName === "H3" ? "h3" : "", h.textContent);
    a.href = "#" + h.id;
    toc.appendChild(a);
  });
  shell.appendChild(side);
  shell.appendChild(main);
  shell.appendChild(toc);
  document.body.insertBefore(top, app);
  document.body.insertBefore(shell, app);
  app.remove();

  menu.addEventListener("click", function () { side.classList.toggle("open"); });
  input.addEventListener("input", function () {
    var q = input.value.trim().toLowerCase();
    side.querySelectorAll("a").forEach(function (a) {
      a.classList.toggle("hide", q.length > 0 && a.textContent.toLowerCase().indexOf(q) < 0);
    });
  });
  var links = toc.querySelectorAll("a");
  function mark() {
    var y = window.scrollY + 90;
    var current = links[0];
    links.forEach(function (a) {
      var node = document.getElementById(a.getAttribute("href").slice(1));
      if (node && node.offsetTop <= y) current = a;
    });
    links.forEach(function (a) { a.classList.toggle("on", a === current); });
  }
  document.addEventListener("scroll", mark, { passive: true });
  mark();
})();
