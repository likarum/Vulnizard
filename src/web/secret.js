// Values that are hidden until asked (enrollment tokens): one button shows or
// hides the value, the other copies it. The same button copies a command
// shown beside it. Without JavaScript the value stays
// hidden; it was shown once when it was created.
(function () {
  "use strict";

  function copy(text) {
    if (navigator.clipboard && window.isSecureContext) return navigator.clipboard.writeText(text);
    // Pages served without TLS (a loopback instance): the old way
    return new Promise(function (resolve, reject) {
      var area = document.createElement("textarea");
      area.value = text;
      area.setAttribute("readonly", "");
      area.className = "offscreen";
      document.body.appendChild(area);
      area.select();
      var done = document.execCommand("copy");
      document.body.removeChild(area);
      if (done) resolve();
      else reject(new Error("copy refused"));
    });
  }

  // A box in the head of a list ticks every line of it
  document.addEventListener("change", function (event) {
    var all = event.target;
    if (!all.matches || !all.matches("input[data-check-all]")) return;
    var boxes = all.closest("table").querySelectorAll("tbody input[type=checkbox]");
    for (var i = 0; i < boxes.length; i++) boxes[i].checked = all.checked;
  });

  document.addEventListener("click", function (event) {
    var button = event.target.closest("button[data-secret]");
    if (!button) return;
    var input = button.parentNode.querySelector("input");
    if (!input) return;
    if (button.getAttribute("data-secret") === "show") {
      var shown = input.type === "password";
      input.type = shown ? "text" : "password";
      button.setAttribute("aria-pressed", shown ? "true" : "false");
      return;
    }
    copy(input.value).then(
      function () {
        var title = button.title === "Copied" ? "Copy" : button.title;
        button.classList.add("done");
        button.title = "Copied";
        setTimeout(function () {
          button.classList.remove("done");
          button.title = title;
        }, 1500);
      },
      function () {
        // Nothing was copied: show it, to be copied by hand
        input.type = "text";
        input.select();
      }
    );
  });
})();
