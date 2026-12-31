/** The picture behind the letters: a wall of log lines in which a few suspicious ones light up and connect.
 *  All lines are made up and use reserved documentation addresses. */
const LINES = [
  "08:31:04 web01 sshd: Accepted publickey for asha from 192.0.2.15",
  "08:44:19 files  read /shared/handbook by meera from 192.0.2.21",
  "09:02:51 web01 sshd: Accepted publickey for dev from 192.0.2.21",
  "01:36:00 web01 sshd: Failed password for dev from 203.0.113.142",
  "09:10:33 files  read /sales/quotes by jonas from 192.0.2.12",
  "09:12:07 sso    login ok kavya from 198.51.100.40 device WS-118",
  "01:36:22 web01 sshd: Failed password for dev from 203.0.113.142",
  "09:15:48 files  read /shared/calendar by asha from 192.0.2.15",
  "09:21:30 sso    login ok liam from 192.0.2.11 device WS-104",
  "01:37:32 web01 sshd: Accepted password for dev from 203.0.113.142",
  "09:26:12 files  write /ops/runbooks by tara from 192.0.2.10",
  "09:31:55 sso    logout noah from 192.0.2.13 device WS-127",
  "01:39:32 web01 sudo: dev COMMAND=/usr/bin/cat /etc/shadow",
  "09:40:02 files  read /eng/wiki by quinn from 192.0.2.10",
];
const HOT = [3, 6, 9, 12];
const ROW = 25;

const QUIET = LINES.filter((_, i) => !HOT.includes(i));
const CHAIN = HOT.map((i) => LINES[i]);
// One incident per column: [horizontal position, first row, gap between its lines]
const COLUMNS = [[-240, 6, 3], [370, 19, 4], [980, 9, 3], [1590, 24, 2]] as const;

export function EvidenceField() {
  return (
    <div aria-hidden className="absolute inset-0 overflow-hidden" style={{ background: "radial-gradient(circle at 10% 15%, #23d3b8, transparent 48%), radial-gradient(circle at 92% 88%, #3f86e8, transparent 44%), linear-gradient(115deg, #0c8a8a, #1a5fb4 60%, #173f86)" }}>
      <svg className="absolute inset-0 h-full w-full" viewBox="0 0 1920 1050" preserveAspectRatio="xMidYMid slice" style={{ transform: "scale(var(--gp-field-scale, 1))" }}>
        {COLUMNS.map(([x, first, gap], c) => {
          const rowOf = (n: number) => first + n * gap, middle = (n: number) => rowOf(n) * ROW + 15;
          return (
            <g key={x} transform={`translate(${x} -14)`} fontFamily="IBM Plex Mono, monospace" fontSize="14">
              {Array.from({ length: 44 }, (_, row) => CHAIN.some((_, n) => rowOf(n) === row) ? null : <text key={row} x={14} y={20 + row * ROW} fill="#ffffff" fillOpacity={0.55}>{QUIET[(row + c * 3) % QUIET.length]}</text>)}
              <path d={CHAIN.map((_, n) => (n ? `C-34 ${middle(n - 1) + ROW} -34 ${middle(n) - ROW} 4 ${middle(n)}` : `M4 ${middle(0)}`)).join(" ")} fill="none" stroke="#ffffff" strokeWidth="2.5" />
              {CHAIN.map((line, n) => <g key={line}><rect x={6} y={4 + rowOf(n) * ROW} width={line.length * 8.43 + 16} height={22} fill="#ffc557" /><text x={14} y={20 + rowOf(n) * ROW} fill="#1a1204">{line}</text></g>)}
            </g>);
        })}
      </svg>
      <div className="veil absolute inset-0 bg-[#0a121a]" style={{ opacity: "calc(var(--gp-reveal, 0) * .94)" }} />
    </div>
  );
}
