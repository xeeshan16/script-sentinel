/*! Example Chat UI v1.0.3 | synthetic fixture */
(function (w, d) {
  var settings = w.exampleChat || {};
  var box = d.getElementById("chat");
  if (box) box.textContent = settings.greeting || "Chat with us";
})(window, document);
