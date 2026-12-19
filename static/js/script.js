// Password strength meter + confirm-password check (encrypt page only).
(function () {
  var pw = document.getElementById("password");
  var bar = document.getElementById("strength-bar");
  var txt = document.getElementById("strength-text");
  var confirm = document.getElementById("confirm_password");
  if (!pw || !bar) return;

  function score(p) {
    var s = 0;
    if (p.length >= 8) s++;
    if (p.length >= 12) s++;
    if (/[a-z]/.test(p) && /[A-Z]/.test(p)) s++;
    if (/\d/.test(p)) s++;
    if (/[^A-Za-z0-9]/.test(p)) s++;
    return s;
  }

  var levels = [
    { w: "10%", c: "#d92d20", t: "Very weak" },
    { w: "25%", c: "#d92d20", t: "Weak" },
    { w: "50%", c: "#f79009", t: "Fair" },
    { w: "75%", c: "#84cc16", t: "Good" },
    { w: "90%", c: "#16a34a", t: "Strong" },
    { w: "100%", c: "#15803d", t: "Very strong" }
  ];

  pw.addEventListener("input", function () {
    var l = levels[score(pw.value)];
    bar.style.width = pw.value ? l.w : "0";
    bar.style.background = l.c;
    if (pw.value) txt.textContent = "Strength: " + l.t;
  });

  if (confirm) {
    confirm.addEventListener("input", function () {
      confirm.setCustomValidity(confirm.value === pw.value ? "" : "Passwords do not match");
    });
  }
})();
