/* Minimal dependency-free sparkline renderer. */
(function () {
  "use strict";

  function rgba(hex, alpha) {
    var value = String(hex || "").replace("#", "");
    if (value.length === 3) {
      value = value.split("").map(function (c) { return c + c; }).join("");
    }
    var num = parseInt(value, 16);
    if (isNaN(num)) return "rgba(56,211,159," + alpha + ")";
    var r = (num >> 16) & 255;
    var g = (num >> 8) & 255;
    var b = num & 255;
    return "rgba(" + r + "," + g + "," + b + "," + alpha + ")";
  }

  function draw(canvas, series, opts) {
    if (!canvas) return;
    opts = opts || {};
    var parent = canvas.parentElement;
    var width = canvas.clientWidth || (parent ? parent.clientWidth : 0) || 300;
    var height = canvas.clientHeight || parseInt(canvas.getAttribute("height"), 10) || 60;
    if (width <= 0) return;

    var dpr = window.devicePixelRatio || 1;
    var pxWidth = Math.round(width * dpr);
    var pxHeight = Math.round(height * dpr);
    if (canvas.width !== pxWidth || canvas.height !== pxHeight) {
      canvas.width = pxWidth;
      canvas.height = pxHeight;
    }

    var ctx = canvas.getContext("2d");
    ctx.setTransform(dpr, 0, 0, dpr, 0, 0);
    ctx.clearRect(0, 0, width, height);

    var top = 4;
    var bottom = 4;
    var left = 2;
    var right = 2;
    var plotW = Math.max(1, width - left - right);
    var plotH = Math.max(1, height - top - bottom);

    var max = 0;
    (series || []).forEach(function (line) {
      (line.values || []).forEach(function (value) {
        if (value != null && value > max) max = value;
      });
    });
    if (!max) max = opts.minMax || 1;

    ctx.strokeStyle = "rgba(255,255,255,0.05)";
    ctx.lineWidth = 1;
    for (var g = 1; g <= 2; g += 1) {
      var y = top + (plotH * g) / 3;
      ctx.beginPath();
      ctx.moveTo(left, y);
      ctx.lineTo(width - right, y);
      ctx.stroke();
    }

    (series || []).forEach(function (line) {
      var values = line.values || [];
      if (!values.length) return;
      var step = values.length > 1 ? plotW / (values.length - 1) : 0;
      var points = values.map(function (value, index) {
        var ratio = Math.max(0, Math.min(1, (value || 0) / max));
        return [left + index * step, top + plotH - ratio * plotH];
      });

      if (line.fill) {
        var gradient = ctx.createLinearGradient(0, top, 0, top + plotH);
        gradient.addColorStop(0, rgba(line.color, 0.26));
        gradient.addColorStop(1, rgba(line.color, 0));
        ctx.beginPath();
        ctx.moveTo(points[0][0], top + plotH);
        points.forEach(function (point) { ctx.lineTo(point[0], point[1]); });
        ctx.lineTo(points[points.length - 1][0], top + plotH);
        ctx.closePath();
        ctx.fillStyle = gradient;
        ctx.fill();
      }

      ctx.beginPath();
      points.forEach(function (point, index) {
        if (index === 0) ctx.moveTo(point[0], point[1]);
        else ctx.lineTo(point[0], point[1]);
      });
      ctx.strokeStyle = line.color || "#38d39f";
      ctx.lineWidth = line.width || 1.6;
      ctx.lineJoin = "round";
      ctx.lineCap = "round";
      ctx.stroke();

      var last = points[points.length - 1];
      ctx.beginPath();
      ctx.arc(last[0], last[1], 2.3, 0, Math.PI * 2);
      ctx.fillStyle = line.color || "#38d39f";
      ctx.fill();
    });
  }

  window.Spark = { draw: draw, rgba: rgba };
})();
