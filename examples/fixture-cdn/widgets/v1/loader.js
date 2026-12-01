/*! Example Chat loader v1.0.3 | synthetic fixture */
(function (d) {
  var base = d.currentScript.src.replace(/loader\.js(\?.*)?$/, "");
  var ui = d.createElement("script");
  ui.async = true;
  ui.src = base + "chat-ui.js";
  d.head.appendChild(ui);
  var config = d.createElement("script");
  config.text = "window.exampleChat = {position: 'bottom-right', greeting: 'Hi!'};";
  d.head.appendChild(config);
})(document);
