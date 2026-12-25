import React, { useState } from "react";
import { Plus, Search, Terminal } from "lucide-react";
import { socApi } from "../api/client";
import type { SecurityEvent } from "../types/soc";

interface Props {
  events: SecurityEvent[];
  onRefresh: () => void;
  onNotify: (msg: string) => void;
}

export const EventsTab: React.FC<Props> = ({ events, onRefresh, onNotify }) => {
  const [search, setSearch] = useState("");
  const [sourceFilter, setSourceFilter] = useState("ALL");
  const [showIngest, setShowIngest] = useState(false);

  const [newSource, setNewSource] = useState("linux");
  const [newType, setNewType] = useState("linux.ssh_login_failed");
  const [newHost, setNewHost] = useState("kali-lab");
  const [newUser, setNewUser] = useState("admin");
  const [newIp, setNewIp] = useState("192.168.56.99");
  const [newMessage, setNewMessage] = useState(
    "Failed password for admin from 192.168.56.99 port 52110 ssh2"
  );

  const filtered = events.filter((ev) => {
    if (sourceFilter !== "ALL" && ev.source !== sourceFilter) return false;
    if (!search.trim()) return true;
    const q = search.toLowerCase();
    return (
      ev.message.toLowerCase().includes(q) ||
      ev.event_type.toLowerCase().includes(q) ||
      ev.host.toLowerCase().includes(q) ||
      (ev.username || "").toLowerCase().includes(q) ||
      (ev.src_ip || "").toLowerCase().includes(q)
    );
  });

  const handleIngest = async (e: React.FormEvent) => {
    e.preventDefault();
    try {
      await socApi.ingestEvent({
        timestamp: new Date().toISOString(),
        source: newSource,
        event_type: newType,
        host: newHost,
        username: newUser || null,
        src_ip: newIp || null,
        message: newMessage,
        raw: newMessage,
      });
      setShowIngest(false);
      onNotify("Telemetry event ingested into SQLite store");
      onRefresh();
    } catch (err: unknown) {
      onNotify(`Ingest failed: ${(err as Error).message}`);
    }
  };

  return (
    <div className="card">
      <div className="card-header" style={{ flexWrap: "wrap" }}>
        <h3 className="card-title">
          <Terminal size={16} color="#22d3ee" />
          Live Telemetry Stream ({filtered.length} events)
        </h3>
        <div style={{ display: "flex", gap: 8, flexWrap: "wrap" }}>
          <div style={{ position: "relative", display: "flex", alignItems: "center" }}>
            <Search
              size={14}
              color="#64748b"
              style={{ position: "absolute", left: 10 }}
            />
            <input
              className="input"
              style={{ paddingLeft: 30, width: 220 }}
              placeholder="Filter IP, user, host, log..."
              value={search}
              onChange={(e) => setSearch(e.target.value)}
            />
          </div>

          <select
            className="select"
            value={sourceFilter}
            onChange={(e) => setSourceFilter(e.target.value)}
          >
            <option value="ALL">All Sources</option>
            <option value="linux">linux</option>
            <option value="windows">windows</option>
            <option value="lab">lab</option>
            <option value="network">network</option>
            <option value="application">application</option>
          </select>

          <button
            className="btn btn-primary btn-sm"
            onClick={() => setShowIngest((v) => !v)}
          >
            <Plus size={14} />
            Ingest Event
          </button>
        </div>
      </div>

      {showIngest && (
        <form
          onSubmit={handleIngest}
          style={{
            marginBottom: 16,
            padding: 14,
            borderRadius: 10,
            border: "1px solid var(--border-accent)",
            background: "rgba(6, 9, 17, 0.8)",
            display: "grid",
            gridTemplateColumns: "repeat(3, minmax(0, 1fr))",
            gap: 10,
          }}
        >
          <select
            className="select"
            value={newSource}
            onChange={(e) => setNewSource(e.target.value)}
          >
            <option value="linux">linux</option>
            <option value="windows">windows</option>
            <option value="lab">lab</option>
            <option value="network">network</option>
          </select>
          <input
            className="input"
            value={newType}
            onChange={(e) => setNewType(e.target.value)}
            placeholder="event_type"
          />
          <input
            className="input"
            value={newHost}
            onChange={(e) => setNewHost(e.target.value)}
            placeholder="host"
          />
          <input
            className="input"
            value={newUser}
            onChange={(e) => setNewUser(e.target.value)}
            placeholder="username"
          />
          <input
            className="input"
            value={newIp}
            onChange={(e) => setNewIp(e.target.value)}
            placeholder="src_ip"
          />
          <input
            className="input"
            value={newMessage}
            onChange={(e) => setNewMessage(e.target.value)}
            placeholder="message"
          />
          <div style={{ gridColumn: "1 / -1", display: "flex", gap: 8 }}>
            <button type="submit" className="btn btn-primary btn-sm">
              Submit Event
            </button>
            <button
              type="button"
              className="btn btn-sm"
              onClick={() => setShowIngest(false)}
            >
              Cancel
            </button>
          </div>
        </form>
      )}

      <div className="table-wrap">
        <table className="soc-table">
          <thead>
            <tr>
              <th>ID</th>
              <th>Timestamp</th>
              <th>Source</th>
              <th>Event Type</th>
              <th>Host</th>
              <th>User</th>
              <th>Source IP</th>
              <th>Message</th>
            </tr>
          </thead>
          <tbody>
            {filtered.slice(0, 100).map((ev) => {
              const isAlert =
                ev.event_type.includes("failed") ||
                ev.event_type.includes("invalid") ||
                ev.event_type.includes("sudo") ||
                ev.event_type.includes("process_created");
              return (
                <tr key={ev.id}>
                  <td className="mono" style={{ color: "var(--text-muted)" }}>
                    #{ev.id}
                  </td>
                  <td className="mono" style={{ whiteSpace: "nowrap", fontSize: 11.5 }}>
                    {ev.timestamp.replace("T", " ").slice(0, 19)}
                  </td>
                  <td>
                    <span className="badge badge-cyan">{ev.source}</span>
                  </td>
                  <td
                    className="mono"
                    style={{
                      color: isAlert ? "#fca5a5" : "#6ee7b7",
                      fontSize: 12,
                    }}
                  >
                    {ev.event_type}
                  </td>
                  <td className="mono">{ev.host}</td>
                  <td className="mono">{ev.username || "-"}</td>
                  <td className="mono">{ev.src_ip || "-"}</td>
                  <td style={{ maxWidth: 380, color: "var(--text-secondary)" }}>
                    {ev.message}
                  </td>
                </tr>
              );
            })}
          </tbody>
        </table>
      </div>
    </div>
  );
};
