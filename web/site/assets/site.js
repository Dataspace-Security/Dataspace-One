/* Dataspace One site: theme switch, scroll reveals, counters. No dependencies. */
(function () {
  var root = document.querySelector("[data-theme]");
  if (!root) return;
  document.documentElement.classList.add("js");
  function setTheme(t) {
    root.setAttribute("data-theme", t);
    var m = document.querySelector('meta[name="theme-color"]');
    if (m) m.setAttribute("content", t === "light" ? "#F5F8FC" : "#060A14");
  }
  document.querySelectorAll("[data-theme-toggle]").forEach(function (b) {
    b.addEventListener("click", function () {
      var t = root.getAttribute("data-theme") === "light" ? "dark" : "light";
      setTheme(t);
      try { localStorage.setItem("ds-theme", t); } catch (e) {}
    });
  });
  document.querySelectorAll("[data-menu]").forEach(function (b) {
    b.addEventListener("click", function () {
      var hd = b.closest("header");
      var open = hd.classList.toggle("open");
      b.setAttribute("aria-expanded", open ? "true" : "false");
    });
  });
  var still = window.matchMedia && window.matchMedia("(prefers-reduced-motion: reduce)").matches;
  var items = document.querySelectorAll("[data-rv],[data-in]");
  var counts = document.querySelectorAll("[data-count]");
  if (still || !("IntersectionObserver" in window)) {
    items.forEach(function (el) { el.classList.add("in"); });
    return;
  }
  var io = new IntersectionObserver(function (es) {
    es.forEach(function (e) {
      if (!e.isIntersecting) return;
      e.target.classList.add("in");
      io.unobserve(e.target);
    });
  }, { rootMargin: "0px 0px -8% 0px" });
  items.forEach(function (el) { io.observe(el); });
  var co = new IntersectionObserver(function (es) {
    es.forEach(function (e) {
      if (!e.isIntersecting) return;
      co.unobserve(e.target);
      var el = e.target, v = parseFloat(el.getAttribute("data-count")), dec = el.hasAttribute("data-dec"),
        suf = el.getAttribute("data-suf") || "", t0 = null;
      function step(ts) {
        if (!t0) t0 = ts;
        var p = Math.min(1, (ts - t0) / 1400), n = v * (1 - Math.pow(1 - p, 3));
        el.textContent = (dec ? n.toFixed(1) : Math.round(n)) + suf;
        if (p < 1) requestAnimationFrame(step);
      }
      requestAnimationFrame(step);
    });
  });
  counts.forEach(function (el) { co.observe(el); });
})();
