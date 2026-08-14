"use client";

import { FormEvent, useEffect, useMemo, useState, type CSSProperties } from "react";
import {
  DirectoryRecord,
  loadVerifiedDirectory,
  normalizeIpfsAddress,
  VerificationReport,
} from "./hiri";

type LoadState = "idle" | "loading" | "verified" | "error";

const previewRecords: DirectoryRecord[] = [
  {
    id: "preview:amina-okafor",
    name: "Amina Okafor",
    type: "Person",
    description: "Community infrastructure researcher working across West Africa.",
    location: "Lagos, Nigeria",
    affiliation: "Civic Mesh Lab",
    email: "",
    telephone: "",
    url: "",
    tags: ["Public infrastructure", "Open data"],
    raw: {},
  },
  {
    id: "preview:andes-commons",
    name: "Andes Commons",
    type: "Organization",
    description: "A cooperative index of watershed restoration projects.",
    location: "Cusco, Peru",
    affiliation: "",
    email: "",
    telephone: "",
    url: "",
    tags: ["Ecology", "Cooperatives"],
    raw: {},
  },
  {
    id: "preview:leila-haddad",
    name: "Leila Haddad",
    type: "Person",
    description: "Archivist and multilingual linked-data practitioner.",
    location: "Tunis, Tunisia",
    affiliation: "Open Memory Network",
    email: "",
    telephone: "",
    url: "",
    tags: ["Archives", "JSON-LD"],
    raw: {},
  },
  {
    id: "preview:north-star-fabrication",
    name: "North Star Fabrication",
    type: "Organization",
    description: "Small-batch assistive technology and open hardware studio.",
    location: "Buffalo, United States",
    affiliation: "",
    email: "",
    telephone: "",
    url: "",
    tags: ["Open hardware", "Accessibility"],
    raw: {},
  },
  {
    id: "preview:mika-tanaka",
    name: "Mika Tanaka",
    type: "Person",
    description: "Designer of local-first public knowledge systems.",
    location: "Kyoto, Japan",
    affiliation: "Field Notes Collective",
    email: "",
    telephone: "",
    url: "",
    tags: ["Local-first", "Civic design"],
    raw: {},
  },
  {
    id: "preview:baltic-language-lab",
    name: "Baltic Language Lab",
    type: "Organization",
    description: "Community-maintained language resources and terminology.",
    location: "Riga, Latvia",
    affiliation: "",
    email: "",
    telephone: "",
    url: "",
    tags: ["Language", "Knowledge graphs"],
    raw: {},
  },
];

function addressFromHash(): string {
  if (typeof window === "undefined") return "";
  const hash = decodeURIComponent(window.location.hash.replace(/^#\/?/, ""));
  if (!hash) return "";
  return hash.replace(/^ipfs\//i, "");
}

function initials(name: string): string {
  return name
    .split(/\s+/)
    .filter(Boolean)
    .slice(0, 2)
    .map((part) => part[0]?.toUpperCase())
    .join("");
}

function compact(value: string, start = 14, end = 9): string {
  if (value.length <= start + end + 1) return value;
  return `${value.slice(0, start)}…${value.slice(-end)}`;
}

function safeWebUrl(value: string): string | null {
  if (!value) return null;
  try {
    const url = new URL(value);
    return url.protocol === "https:" || url.protocol === "http:" ? url.toString() : null;
  } catch {
    return null;
  }
}

function formatDate(value: string): string {
  const date = new Date(value);
  return Number.isNaN(date.valueOf())
    ? value
    : new Intl.DateTimeFormat("en", {
        dateStyle: "medium",
        timeStyle: "short",
      }).format(date);
}

function CopyButton({ value, label }: { value: string; label: string }) {
  const [copied, setCopied] = useState(false);
  async function copy() {
    try {
      await navigator.clipboard.writeText(value);
      setCopied(true);
      window.setTimeout(() => setCopied(false), 1800);
    } catch {
      setCopied(false);
    }
  }
  return (
    <button className="copy-button" type="button" onClick={copy} aria-label={`Copy ${label}`}>
      {copied ? "Copied" : "Copy"}
    </button>
  );
}

function TrustPanel({ report, onClose }: { report: VerificationReport; onClose: () => void }) {
  return (
    <div className="trust-overlay" role="presentation" onMouseDown={onClose}>
      <aside
        className="trust-panel"
        role="dialog"
        aria-modal="true"
        aria-labelledby="trust-title"
        onMouseDown={(event) => event.stopPropagation()}
      >
        <div className="panel-heading">
          <div>
            <p className="eyebrow">Verification receipt</p>
            <h2 id="trust-title">How this package was verified</h2>
          </div>
          <button className="close-button" type="button" onClick={onClose} aria-label="Close receipt">
            Close
          </button>
        </div>

        <div className="verified-seal">
          <span className="seal-mark" aria-hidden="true">✓</span>
          <div>
            <strong>Package verified</strong>
            <span>Integrity, authority key, lifecycle, and signatures passed in this browser.</span>
          </div>
        </div>

        <ol className="check-list">
          {report.checks.map((check) => (
            <li key={check}>
              <span aria-hidden="true">✓</span>
              {check}
            </li>
          ))}
        </ol>

        <dl className="receipt-list">
          <div>
            <dt>Authority</dt>
            <dd><code>{report.authority}</code><CopyButton value={report.authority} label="authority" /></dd>
          </div>
          <div>
            <dt>Manifest</dt>
            <dd><code>{report.manifestHash}</code><CopyButton value={report.manifestHash} label="manifest hash" /></dd>
          </div>
          <div>
            <dt>Current content</dt>
            <dd><code>{report.contentHash}</code><CopyButton value={report.contentHash} label="content hash" /></dd>
          </div>
          {report.keyDocumentHash && (
            <div>
              <dt>Key Document</dt>
              <dd><code>{report.keyDocumentHash}</code><CopyButton value={report.keyDocumentHash} label="Key Document hash" /></dd>
            </div>
          )}
          <div>
            <dt>Signing key</dt>
            <dd><code>{report.signingKeyId}</code><span className="key-status">{report.signingKeyStatus}</span></dd>
          </div>
          <div>
            <dt>Package</dt>
            <dd><code>{report.packageUri}</code><CopyButton value={report.packageUri} label="package URI" /></dd>
          </div>
          <div className="receipt-split">
            <span><dt>Signed</dt><dd>{formatDate(report.signedAt)}</dd></span>
            <span><dt>Version</dt><dd>{report.version} · {report.branch}</dd></span>
          </div>
          <div className="receipt-split">
            <span><dt>Chain</dt><dd>{report.chainDepth} version{report.chainDepth === 1 ? "" : "s"}</dd></span>
            <span><dt>Transport</dt><dd>{report.cached ? "Offline cache" : report.gateway}</dd></span>
          </div>
        </dl>

        <p className="receipt-note">
          The gateway only delivered bytes. Cryptographic verification proves control of the
          package authority key; it does not by itself prove a real-world identity or endorsement.
        </p>
        {report.contentNotice && <p className="receipt-note content-notice">{report.contentNotice}</p>}
      </aside>
    </div>
  );
}

function RecordDetail({
  record,
  verified,
  authority,
  onClose,
}: {
  record: DirectoryRecord;
  verified: boolean;
  authority?: string;
  onClose: () => void;
}) {
  const url = safeWebUrl(record.url);
  return (
    <div className="detail-overlay" role="presentation" onMouseDown={onClose}>
      <article
        className="detail-card"
        role="dialog"
        aria-modal="true"
        aria-labelledby="detail-name"
        onMouseDown={(event) => event.stopPropagation()}
      >
        <button className="close-button detail-close" type="button" onClick={onClose} aria-label="Close profile">
          Close
        </button>
        <div className="detail-top">
          <div className={`avatar avatar-${record.type.toLowerCase().replace(/\s+/g, "-")}`}>
            {initials(record.name)}
          </div>
          <div>
            <p className="record-type">{record.type}</p>
            <h2 id="detail-name">{record.name}</h2>
            <p className="location-line">{record.location}</p>
          </div>
        </div>
        {record.description && <p className="detail-description">{record.description}</p>}
        {record.tags.length > 0 && (
          <div className="tag-row">
            {record.tags.map((tag) => <span key={tag}>{tag}</span>)}
          </div>
        )}
        <dl className="profile-facts">
          {record.affiliation && <div><dt>Affiliation</dt><dd>{record.affiliation}</dd></div>}
          {record.email && <div><dt>Email</dt><dd><a href={`mailto:${record.email}`}>{record.email}</a></dd></div>}
          {record.telephone && <div><dt>Telephone</dt><dd>{record.telephone}</dd></div>}
          {url && <div><dt>Website</dt><dd><a href={url} target="_blank" rel="noreferrer">{url}</a></dd></div>}
          {record.authorizationStatus && <div><dt>Authorization</dt><dd>{record.authorizationStatus}</dd></div>}
          {record.sourceReviewed && <div><dt>Source reviewed</dt><dd>{record.sourceReviewed}</dd></div>}
          <div><dt>HIRI identifier</dt><dd><code>{record.id}</code></dd></div>
        </dl>
        <div className={`profile-provenance ${verified ? "is-verified" : ""}`}>
          <span className="seal-mark small" aria-hidden="true">{verified ? "✓" : "·"}</span>
          <div>
            <strong>{verified ? "Cryptographically verified" : "Illustrative preview"}</strong>
            <span>
              {verified && authority
                ? `Signed by ${compact(authority, 22, 12)}`
                : "Load a HIRI package to verify provenance."}
            </span>
          </div>
        </div>
      </article>
    </div>
  );
}

export default function DirectoryApp() {
  const [source, setSource] = useState(() => addressFromHash());
  const [state, setState] = useState<LoadState>("idle");
  const [error, setError] = useState("");
  const [records, setRecords] = useState<DirectoryRecord[]>(previewRecords);
  const [report, setReport] = useState<VerificationReport | null>(null);
  const [query, setQuery] = useState("");
  const [typeFilter, setTypeFilter] = useState("All");
  const [selected, setSelected] = useState<DirectoryRecord | null>(null);
  const [trustOpen, setTrustOpen] = useState(false);

  async function load(address: string) {
    setState("loading");
    setError("");
    setReport(null);
    setSelected(null);
    try {
      const directory = await loadVerifiedDirectory(address);
      setRecords(directory.records);
      setReport(directory.report);
      setState("verified");
      setQuery("");
      setTypeFilter("All");
    } catch (loadError) {
      setRecords(previewRecords);
      setState("error");
      setError(loadError instanceof Error ? loadError.message : "The package could not be loaded.");
    }
  }

  useEffect(() => {
    const fromRoute = addressFromHash();
    const initialLoad = fromRoute
      ? window.setTimeout(() => void load(fromRoute), 0)
      : undefined;
    const handleHashChange = () => {
      const next = addressFromHash();
      if (!next) return;
      setSource(next);
      void load(next);
    };
    window.addEventListener("hashchange", handleHashChange);
    return () => {
      if (initialLoad !== undefined) window.clearTimeout(initialLoad);
      window.removeEventListener("hashchange", handleHashChange);
    };
  }, []);

  useEffect(() => {
    function handleKey(event: KeyboardEvent) {
      if (event.key === "Escape") {
        setSelected(null);
        setTrustOpen(false);
      }
    }
    window.addEventListener("keydown", handleKey);
    return () => window.removeEventListener("keydown", handleKey);
  }, []);

  function submit(event: FormEvent<HTMLFormElement>) {
    event.preventDefault();
    try {
      const normalized = normalizeIpfsAddress(source);
      const nextHash = `#/ipfs/${normalized}`;
      if (window.location.hash === nextHash) void load(normalized);
      else window.location.hash = nextHash;
    } catch (validationError) {
      setState("error");
      setError(validationError instanceof Error ? validationError.message : "Invalid IPFS address.");
    }
  }

  const types = useMemo(
    () => ["All", ...Array.from(new Set(records.map((record) => record.type))).sort()],
    [records],
  );
  const visibleRecords = useMemo(() => {
    const needle = query.trim().toLowerCase();
    return records.filter((record) => {
      const matchesType = typeFilter === "All" || record.type === typeFilter;
      const haystack = [
        record.name,
        record.type,
        record.location,
        record.affiliation,
        record.description,
        ...record.tags,
      ]
        .join(" ")
        .toLowerCase();
      return matchesType && (!needle || haystack.includes(needle));
    });
  }, [records, query, typeFilter]);

  const verified = state === "verified" && Boolean(report);

  return (
    <main>
      <header className="site-header">
        <a className="brand" href="#top" aria-label="HIRI Index home">
          <span className="brand-mark" aria-hidden="true">H</span>
          <span>HIRI <b>INDEX</b></span>
        </a>
        <nav aria-label="Primary navigation">
          <a href="#directory">Directory</a>
          <a href="#how-it-works">How it works</a>
          <a href="https://skreen5hot.github.io/HIRI/dev/developer-guide.html" target="_blank" rel="noreferrer">Protocol</a>
        </nav>
        <span className="network-status"><i aria-hidden="true" /> Browser-only</span>
      </header>

      <section className="hero" id="top">
        <div className="world-grid" aria-hidden="true">
          <span className="grid-orbit orbit-one" />
          <span className="grid-orbit orbit-two" />
          <span className="grid-dot dot-one" />
          <span className="grid-dot dot-two" />
          <span className="grid-dot dot-three" />
        </div>
        <div className="hero-content">
          <p className="eyebrow">A directory with receipts</p>
          <h1>Find anyone.<br /><em>Trust the source.</em></h1>
          <p className="hero-copy">
            A global directory read directly from IPFS. Every author, edit, and entry is
            traceable to a cryptographic authority—without accounts, databases, or a server.
          </p>

          <form className="resolver-form" onSubmit={submit} aria-label="Open a HIRI package">
            <span className="resolver-prefix">ipfs://</span>
            <input
              value={source}
              onChange={(event) => setSource(event.target.value)}
              placeholder="bafy…/hiri-package.json"
              aria-label="IPFS CID or address"
              spellCheck={false}
              autoCapitalize="none"
              autoCorrect="off"
            />
            <button type="submit" disabled={state === "loading"}>
              {state === "loading" ? "Verifying…" : "Open directory"}
            </button>
          </form>
          <p className="route-hint">
            Or append <code>#/ipfs/&lt;CID&gt;</code> to this page’s URL and share it.
          </p>

          {state === "loading" && (
            <div className="load-status" role="status" aria-live="polite">
              <span className="spinner" aria-hidden="true" />
              <div><strong>Resolving the package</strong><span>Fetch → hash → signature → chain → directory</span></div>
            </div>
          )}
          {state === "error" && (
            <div className="error-status" role="alert">
              <strong>Not opened</strong><span>{error}</span>
            </div>
          )}
          {verified && report && (
            <button className="hero-receipt" type="button" onClick={() => setTrustOpen(true)}>
              <span className="seal-mark" aria-hidden="true">✓</span>
              <span><strong>Package verified</strong><small>{report.entryCount} hashed entries · chain depth {report.chainDepth}</small></span>
              <b>View receipt</b>
            </button>
          )}
        </div>
        <div className="hero-proof" aria-label="Directory principles">
          <div><strong>01</strong><span>No server</span></div>
          <div><strong>02</strong><span>Content addressed</span></div>
          <div><strong>03</strong><span>Signer verified</span></div>
        </div>
      </section>

      <section className="directory-section" id="directory">
        <div className="section-intro">
          <div>
            <p className="eyebrow">{verified ? "Live package" : "Interface preview"}</p>
            <h2>{verified ? "Verified directory" : "A human directory, not a data dump"}</h2>
            <p>
              {verified
                ? `${records.length} named entr${records.length === 1 ? "y" : "ies"} from version ${report?.version}.`
                : "These illustrative entries show how signed JSON-LD becomes a useful, searchable public index."}
            </p>
            {verified && report?.contentNotice && (
              <p className="authorization-notice"><strong>Publisher notice:</strong> {report.contentNotice}</p>
            )}
          </div>
          <div className={`source-card ${verified ? "source-verified" : ""}`}>
            <span>{verified ? "Verified source" : "Waiting for a source"}</span>
            <strong>{verified && report ? compact(report.authority, 22, 12) : "Append an IPFS address above"}</strong>
            {verified && report && (
              <button type="button" onClick={() => setTrustOpen(true)}>Inspect provenance</button>
            )}
          </div>
        </div>

        <div className="directory-toolbar">
          <label className="directory-search">
            <span>Search</span>
            <input
              value={query}
              onChange={(event) => setQuery(event.target.value)}
              placeholder="Name, location, expertise…"
            />
          </label>
          <div className="type-filters" aria-label="Filter by entry type">
            {types.map((type) => (
              <button
                type="button"
                key={type}
                className={typeFilter === type ? "active" : ""}
                onClick={() => setTypeFilter(type)}
              >
                {type}
              </button>
            ))}
          </div>
          <span className="result-count">{visibleRecords.length} result{visibleRecords.length === 1 ? "" : "s"}</span>
        </div>

        {visibleRecords.length > 0 ? (
          <div className="record-grid">
            {visibleRecords.map((record, index) => (
              <button
                className="record-card"
                type="button"
                key={record.id}
                onClick={() => setSelected(record)}
                style={{ "--delay": `${Math.min(index, 8) * 45}ms` } as CSSProperties}
              >
                <div className="record-head">
                  <span className={`avatar avatar-${record.type.toLowerCase().replace(/\s+/g, "-")}`}>
                    {initials(record.name)}
                  </span>
                  <span className={`card-proof ${verified ? "is-verified" : ""}`}>
                    {verified ? "✓ Verified" : "Preview"}
                  </span>
                </div>
                <p className="record-type">{record.type}</p>
                <h3>{record.name}</h3>
                <p className="location-line">{record.location}</p>
                {record.description && <p className="record-description">{record.description}</p>}
                {record.authorizationStatus && (
                  <p className="record-authorization">{record.authorizationStatus}</p>
                )}
                {record.tags.length > 0 && (
                  <div className="tag-row">
                    {record.tags.slice(0, 3).map((tag) => <span key={tag}>{tag}</span>)}
                  </div>
                )}
                <span className="view-profile">View entry <i aria-hidden="true">→</i></span>
              </button>
            ))}
          </div>
        ) : (
          <div className="empty-state">
            <strong>No matching entries</strong>
            <span>Try a broader term or clear the type filter.</span>
          </div>
        )}
      </section>

      <section className="method-section" id="how-it-works">
        <div className="method-heading">
          <p className="eyebrow">Trust is a process</p>
          <h2>Verify first.<br />Render second.</h2>
        </div>
        <ol className="method-steps">
          <li><span>01</span><div><strong>Resolve</strong><p>The CID and optional path are read from the URL, then retrieved through an IPFS gateway.</p></div></li>
          <li><span>02</span><div><strong>Recompute</strong><p>Every package entry is decoded and its SHA-256 address is recomputed locally.</p></div></li>
          <li><span>03</span><div><strong>Authenticate</strong><p>The authority is derived from the public key and every JCS manifest signature is checked.</p></div></li>
          <li><span>04</span><div><strong>Present</strong><p>Only verified current content is shaped into searchable directory entries.</p></div></li>
        </ol>
      </section>

      <footer>
        <a className="brand footer-brand" href="#top"><span className="brand-mark">H</span><span>HIRI <b>INDEX</b></span></a>
        <p>Content can live anywhere. Authority remains cryptographic.</p>
        <div><span>Static by design</span><span>HIRI Protocol v3.1.1</span></div>
      </footer>

      {selected && (
        <RecordDetail
          record={selected}
          verified={verified}
          authority={report?.authority}
          onClose={() => setSelected(null)}
        />
      )}
      {trustOpen && report && <TrustPanel report={report} onClose={() => setTrustOpen(false)} />}
    </main>
  );
}
