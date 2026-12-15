// A faceted Carbon mark, with contour lines drawn in the current status tone.
export function Crystal() {
  return (
    <svg className="crystal" viewBox="0 0 300 192" aria-hidden="true">
      <defs>
        <radialGradient id="glow">
          <stop stopColor="currentColor" stopOpacity=".24" />
          <stop offset="1" stopColor="currentColor" stopOpacity="0" />
        </radialGradient>
        <linearGradient id="facet" x1="0" x2="1" y1="0" y2="1">
          <stop stopColor="white" stopOpacity=".95" />
          <stop offset="1" stopColor="currentColor" stopOpacity=".3" />
        </linearGradient>
        <pattern id="grid" patternUnits="userSpaceOnUse" width="13" height="13">
          <circle cx="2" cy="2" r=".7" fill="currentColor" opacity=".28" />
        </pattern>
      </defs>
      <ellipse cx="153" cy="97" rx="136" ry="113" fill="url(#glow)" />
      <rect width="300" height="192" fill="url(#grid)" />
      <g
        fill="none"
        stroke="currentColor"
        transform="translate(154 96) rotate(21)"
      >
        {[0, 1, 2, 3, 4, 5, 6].map((i) => (
          <path
            key={i}
            transform={"scale(" + (1.14 + i * 0.2) + ")"}
            opacity={0.5 - i * 0.064}
            strokeWidth=".55"
            d="M-23 -50 12 -52 29 -21 29 24 6 54 -25 44 -30 12Z"
          />
        ))}
      </g>
      <g
        transform="translate(154 96) rotate(21)"
        fill="currentColor"
        stroke="currentColor"
        strokeWidth="1.25"
        strokeLinejoin="round"
      >
        <path
          d="M-23 -50 12 -52 29 -21 29 24 6 54 -25 44 -30 12Z"
          fillOpacity=".15"
        />
        <path d="M-23 -50 12 -52 2 -12 -30 12Z" fill="url(#facet)" />
        <path d="M12 -52 29 -21 29 24 11 19 2 -12Z" fillOpacity=".46" />
        <path d="M-30 12 2 -12 6 54 -25 44Z" fillOpacity=".22" />
        <path d="M2 -12 11 19 6 54Z" fillOpacity=".78" />
        <path d="M29 24 11 19 6 54Z" fill="url(#facet)" />
      </g>
    </svg>
  );
}
