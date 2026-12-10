(function () {
  var NAV = [
  {
    "group": "First steps",
    "items": [
      [
        "Overview",
        "/docs/"
      ],
      [
        "User guide",
        "/docs/guide/"
      ],
      [
        "Get started",
        "/docs/get-started/"
      ],
      [
        "Sign in and workspaces",
        "/docs/sign-in/"
      ],
      [
        "Feature catalogue",
        "/docs/catalogue/"
      ],
      [
        "Support matrix",
        "/docs/support-matrix/"
      ]
    ]
  },
  {
    "group": "Console help",
    "items": [
      [
        "Home and Incidents",
        "/docs/help/incidents/"
      ],
      [
        "Protect",
        "/docs/help/protect/"
      ],
      [
        "Devices",
        "/docs/help/devices/"
      ],
      [
        "Reports",
        "/docs/help/reports/"
      ],
      [
        "Settings",
        "/docs/help/settings/"
      ]
    ]
  },
  {
    "group": "Product",
    "items": [
      [
        "Detection and classification",
        "/docs/detection/"
      ],
      [
        "Channels",
        "/docs/channels/"
      ],
      [
        "AI usage",
        "/docs/ai/"
      ],
      [
        "Policies",
        "/docs/policies/"
      ],
      [
        "Incidents and risk",
        "/docs/incidents/"
      ],
      [
        "Fleet",
        "/docs/fleet/"
      ],
      [
        "Device management",
        "/docs/devices/"
      ],
      [
        "Patch management",
        "/docs/patches/"
      ],
      [
        "Patch checklist",
        "/docs/patches/checklist/"
      ],
      [
        "Compliance and audit",
        "/docs/compliance/"
      ],
      [
        "Identity and access",
        "/docs/identity/"
      ],
      [
        "Plans and billing",
        "/docs/billing/"
      ],
      [
        "Account and trial",
        "/docs/account/"
      ],
      [
        "Creating a workspace",
        "/docs/signup/"
      ],
      [
        "Notifications",
        "/docs/notifications/"
      ],
      [
        "Webhooks",
        "/docs/webhooks/"
      ],
      [
        "Console",
        "/docs/console/"
      ],
      [
        "Search and the command palette",
        "/docs/search/"
      ],
      [
        "Integrations",
        "/docs/integrations/"
      ],
      [
        "Cloud and database connectors",
        "/docs/connectors/"
      ],
      [
        "Approvals and workflows",
        "/docs/approvals/"
      ],
      [
        "Reports and insights",
        "/docs/reports/"
      ],
      [
        "App control and device groups",
        "/docs/app-control/"
      ],
      [
        "Servers and infrastructure patching",
        "/docs/servers/"
      ],
      [
        "Containers, Kubernetes and cloud updates",
        "/docs/containers/"
      ],
      [
        "Insider risk and self-service",
        "/docs/insider-risk/"
      ],
      [
        "Privacy controls",
        "/docs/privacy/"
      ],
      [
        "Directory sign-in, JIT and organisation",
        "/docs/identity/directory/"
      ],
      [
        "Editions",
        "/docs/editions/"
      ],
      [
        "India readiness",
        "/docs/india/"
      ]
    ]
  },
  {
    "group": "Run the product",
    "items": [
      [
        "Platform and licensing",
        "/docs/platform/"
      ],
      [
        "Production operations",
        "/docs/operations/"
      ],
      [
        "Self-hosting",
        "/docs/self-hosting/"
      ],
      [
        "Helm chart",
        "/docs/deploy/helm/"
      ],
      [
        "Appliance",
        "/docs/deploy/appliance/"
      ],
      [
        "Sizing",
        "/docs/deploy/sizing/"
      ],
      [
        "Key managers and HSMs",
        "/docs/deploy/keys/"
      ],
      [
        "Regions",
        "/docs/deploy/regions/"
      ],
      [
        "Air-gapped deployments",
        "/docs/deploy/airgap/"
      ],
      [
        "Air-gapped install",
        "/docs/deploy/airgap/install/"
      ],
      [
        "Mass deployment",
        "/docs/deploy/"
      ],
      [
        "Intune",
        "/docs/deploy/intune/"
      ],
      [
        "Group Policy and SCCM",
        "/docs/deploy/gpo/"
      ],
      [
        "Linux",
        "/docs/deploy/linux/"
      ],
      [
        "Ansible",
        "/docs/deploy/ansible/"
      ],
      [
        "Jamf",
        "/docs/deploy/jamf/"
      ],
      [
        "Browser extension",
        "/docs/deploy/browser/"
      ],
      [
        "Outlook add-in",
        "/docs/deploy/outlook/"
      ],
      [
        "Google sign-in",
        "/docs/deploy/google/"
      ],
      [
        "Remote connect",
        "/docs/deploy/remote/"
      ],
      [
        "Proxies and PAC files",
        "/docs/deploy/proxy/"
      ],
      [
        "Golden images and VDI",
        "/docs/deploy/vdi/"
      ],
      [
        "Finding unmanaged machines",
        "/docs/deploy/unmanaged/"
      ],
      [
        "Antivirus exclusions",
        "/docs/deploy/av-exclusions/"
      ],
      [
        "Sentinel",
        "/docs/deploy/sentinel/"
      ],
      [
        "Installer signing",
        "/docs/deploy/signing/"
      ],
      [
        "What is not built",
        "/docs/not-built/"
      ]
    ]
  },
  {
    "group": "DSS Patcher (offline)",
    "items": [
      [
        "Overview",
        "/docs/dss-patcher/"
      ],
      [
        "Getting updates",
        "/docs/dss-patcher/acquisition/"
      ],
      [
        "Server and deployments",
        "/docs/dss-patcher/server/"
      ],
      [
        "Endpoints and the agent",
        "/docs/dss-patcher/endpoints/"
      ],
      [
        "Verification, end to end",
        "/docs/dss-patcher/verification/"
      ],
      [
        "Upgrading DSS Patcher",
        "/docs/dss-patcher/upgrades/"
      ],
      [
        "Antivirus and code signing",
        "/docs/dss-patcher/antivirus/"
      ],
      [
        "Security, audit and compliance",
        "/docs/dss-patcher/security/"
      ],
      [
        "Running the server",
        "/docs/dss-patcher/operations/"
      ],
      [
        "Release history",
        "/docs/dss-patcher/releases/"
      ],
      [
        "What is not built",
        "/docs/dss-patcher/not-built/"
      ]
    ]
  },
  {
    "group": "Reference",
    "items": [
      [
        "The agent",
        "/docs/agent/"
      ],
      [
        "Agent protocol",
        "/docs/agent/protocol/"
      ],
      [
        "Policy model",
        "/docs/reference/policy-model/"
      ],
      [
        "Detection",
        "/docs/reference/detection/"
      ],
      [
        "Kernel enforcement components",
        "/docs/reference/enforcement-shims/"
      ],
      [
        "Linux enforcement",
        "/docs/reference/enforcement-linux/"
      ],
      [
        "Service levels",
        "/docs/reference/slo/"
      ],
      [
        "Support",
        "/docs/reference/support/"
      ],
      [
        "Reporting a vulnerability",
        "/docs/reference/security/"
      ]
    ]
  },
  {
    "group": "Support",
    "items": [
      [
        "Runbooks",
        "/docs/support/"
      ],
      [
        "Sign-in and the code email",
        "/docs/support/sign-in/"
      ],
      [
        "A device stopped reporting",
        "/docs/support/agent/"
      ],
      [
        "A rollout is not moving",
        "/docs/support/rollout/"
      ],
      [
        "SIEM forwarding",
        "/docs/support/siem/"
      ],
      [
        "Backup and restore",
        "/docs/support/backup/"
      ],
      [
        "Disaster recovery",
        "/docs/support/disaster-recovery/"
      ],
      [
        "Point-in-time recovery",
        "/docs/support/pitr/"
      ],
      [
        "Upgrade and roll back",
        "/docs/support/upgrade/"
      ],
      [
        "Release approval",
        "/docs/support/release-approval/"
      ],
      [
        "Restore drill",
        "/docs/support/restore/"
      ],
      [
        "DR drill",
        "/docs/support/drill/"
      ],
      [
        "Break glass",
        "/docs/support/break-glass/"
      ],
      [
        "Patch key rotation",
        "/docs/support/patch-keys/"
      ],
      [
        "Platform operator",
        "/docs/support/platform-operator/"
      ],
      [
        "Audit chain rollback",
        "/docs/support/audit-rollback/"
      ],
      [
        "Agent listener",
        "/docs/support/agent-listener/"
      ]
    ]
  }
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
  input.setAttribute("autocomplete", "off");
  var hits = el("div", "hits");
  hits.hidden = true;
  search.appendChild(input);
  search.appendChild(hits);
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

  function paintNav() {
    side.textContent = "";
    NAV.forEach(function (g) {
      side.appendChild(el("div", "g", g.group));
      g.items.forEach(function (it) {
        var a = el("a", here === it[1] ? "on" : "", it[0]);
        a.href = it[1];
        side.appendChild(a);
      });
    });
    var current = side.querySelector("a.on");
    if (current) current.scrollIntoView({ block: "nearest" });
  }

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

  var index = [];
  function showHits(q) {
    hits.textContent = "";
    if (q.length < 2) {
      hits.hidden = true;
      return;
    }
    var found = index.filter(function (item) {
      return (item.title + " " + item.text + " " + item.group).toLowerCase().indexOf(q) >= 0;
    }).slice(0, 8);
    if (!found.length) {
      hits.appendChild(el("p", "empty", "No matching page"));
      hits.hidden = false;
      return;
    }
    found.forEach(function (item) {
      var a = el("a", "", "");
      a.href = item.href;
      a.appendChild(el("b", "", item.title));
      a.appendChild(el("span", "", item.group));
      hits.appendChild(a);
    });
    hits.hidden = false;
  }
  input.addEventListener("input", function () {
    showHits(input.value.trim().toLowerCase());
  });
  input.addEventListener("keydown", function (ev) {
    if (ev.key === "Escape") {
      hits.hidden = true;
      input.blur();
    }
  });
  document.addEventListener("click", function (ev) {
    if (!search.contains(ev.target)) hits.hidden = true;
  });
  fetch("/site-assets/docs-index.json")
    .then(function (r) { return r.json(); })
    .then(function (data) { index = data; })
    .catch(function () { index = []; });

  var links = toc.querySelectorAll("a");
  function mark() {
    var line = main.getBoundingClientRect().top + 24;
    var current = links[0];
    links.forEach(function (a) {
      var node = document.getElementById(a.getAttribute("href").slice(1));
      if (node && node.getBoundingClientRect().top <= line) current = a;
    });
    links.forEach(function (a) { a.classList.toggle("on", a === current); });
  }
  main.addEventListener("scroll", mark, { passive: true });
  mark();
  paintNav();
})();
