import { memo, useEffect, useRef } from "react";
import { ShieldCheck } from "lucide-react";

// A synthetic print built from nested curves, independent of any identity data.
function draw(canvas) {
  const ctx = canvas.getContext("2d");
  const s = 3;
  canvas.width = 360 * s;
  canvas.height = 430 * s;
  ctx.scale(s, s);
  ctx.translate(180, 210);
  ctx.lineCap = "round";
  ctx.lineJoin = "round";
  ctx.strokeStyle = "#fff";
  let seed = 315;
  function rand() {
    seed = (1664525 * seed + 1013904223) >>> 0;
    return seed / 4294967296;
  }
  const { sin, cos, PI, hypot } = Math;
  function line(points, width = 2.6) {
    let gap = 0,
      run = 0;
    ctx.beginPath();
    ctx.lineWidth = width;
    for (let i = 0; i < points.length; i++) {
      const [x, y] = points[i];
      const edge =
        hypot(x / 144, (y + 3) / 192) +
        0.012 * sin(x / 17 + y / 15) +
        0.009 * cos(x / 7);
      if (edge > 1.04 || (edge > 0.96 && rand() < 0.065) || rand() < 0.005)
        gap = 3 + rand() * 10;
      if (gap > 0) {
        gap--;
        run = 0;
        continue;
      }
      const a =
          x + sin(y / 11) * 1.16 + cos(x / 8 + y / 13) * 0.49 + 0.27 * rand(),
        b =
          y +
          0.75 * cos(x / 12 - y / 19) +
          sin(y / 7 + x / 16) * 0.55 +
          0.27 * rand();
      if (run++) ctx.lineTo(a, b);
      else ctx.moveTo(a, b);
    }
    ctx.stroke();
  }
  // Offset the ridge centres and stretch the lower loops towards the palm.
  for (let i = 0; i < 39; i++) {
    const r = 4.5 + i * 4.67,
      pts = [];
    for (let j = 0; j <= Math.ceil(r * 8); j++) {
      const a = (j / Math.ceil(r * 8)) * PI * 2;
      let y =
        -24 +
        1.22 * r * sin(a) +
        14 * (1 - Math.exp(-r / 28)) +
        9 * cos(2 * a) * Math.min(r / 70, 1);
      if (y > 0) y += Math.min(y * 0.9, 50) * Math.exp(-r / 75);
      let x =
        r * cos(a) +
        6 * sin(2 * a) * Math.min(r / 120, 1) +
        13 * sin(y / 38 + 0.7) * Math.exp(-r / 130) -
        8;
      if (y > 0) x -= y * y * 0.0021;
      if (y > 10 && x > 15) y += 0.0016 * x * x;
      pts.push([x, y]);
    }
    line(pts, 2.48 + 0.32 * sin(i * 2.14));
  }
  // Fine gaps vary the ink density at the edges.
  ctx.globalCompositeOperation = "destination-in";
  const fade = ctx.createRadialGradient(0, 0, 90, 0, 0, 150);
  fade.addColorStop(0, "#fff");
  fade.addColorStop(0.75, "#fffd");
  fade.addColorStop(1, "#fff0");
  ctx.scale(1, 1.36);
  ctx.fillStyle = fade;
  ctx.fillRect(-180, -180, 360, 360);
  ctx.globalCompositeOperation = "destination-out";
  for (let i = 0; i < 19500; i++) {
    ctx.globalAlpha = 0.1 + rand() * 0.6;
    ctx.fillRect(
      rand() * 312 - 156,
      rand() * 300 - 150,
      0.32 + rand() * 0.68,
      0.35 + rand() * 0.55,
    );
  }
  ctx.globalCompositeOperation = "source-in";
  ctx.globalAlpha = 1;
  ctx.fillStyle = getComputedStyle(canvas).color;
  ctx.fillRect(-190, -190, 380, 380);
}
export const Print = memo(function Print() {
  const ref = useRef(null);
  useEffect(() => {
    const paint = () => draw(ref.current);
    paint();
    const observer = new MutationObserver(paint);
    observer.observe(document.documentElement, {
      attributes: true,
      attributeFilter: ["data-theme"],
    });
    return () => observer.disconnect();
  }, []);
  return <canvas className="print" ref={ref} aria-hidden="true" />;
});
export default function Fingerprint() {
  return (
    <div className="impression" aria-hidden="true">
      <svg
        viewBox="-290 -242 580 484"
        fill="none"
        stroke="currentColor"
        className="orbit"
      >
        <circle r="211" strokeWidth=".8" opacity=".45" />
        <circle r="175" strokeDasharray="2 5" opacity=".55" />
        <path d="M-274 0H274 M0 -236V236" strokeDasharray="3 5" opacity=".44" />
        {Array.from({ length: 120 }, (_, i) => (
          <path
            key={i}
            d={"M0 -216v-" + (i % 5 === 0 ? 9 : 3)}
            transform={"rotate(" + i * 3 + ")"}
            strokeWidth={i % 5 === 0 ? 1.1 : 0.7}
            opacity={i % 5 === 0 ? 0.8 : 0.55}
          />
        ))}
        {[0, 90, 180, 270].map((d) => (
          <g key={d} transform={"rotate(" + d + ")"}>
            <path d="M-185 -179h12m-6 -6v12" strokeWidth="1.3" />
            <circle
              cx="0"
              cy="-211"
              r="3"
              fill="var(--paper)"
              strokeWidth="1.2"
            />
          </g>
        ))}
      </svg>
      <Print />
      <span className="scanbeam" />
      <div className="seal">
        <ShieldCheck strokeWidth={1.55} />
      </div>
    </div>
  );
}
