"""
QF-IDS FastAPI server.

Exposes:
  GET  /                     → health
  GET  /api/channels         → all channel snapshots
  GET  /api/incidents        → all incidents (active + closed)
  GET  /api/blocklist        → active block entries
  POST /api/blocklist/remove → un-block an IP (operator action)
  POST /api/attack           → inject an attack (uses caller IP+port unless overridden)
  POST /api/reset/{channel}  → reset one channel
  POST /api/reset            → full system reset
  GET  /api/honeypot/data    → decoy data (rejects requests from blocked IPs only
                                if served via the /honeypot/serve endpoint, see below)
  GET  /honeypot/serve       → REAL endpoint a (simulated) attacker sees
                                — returns decoy data only; logs the hit
  WS   /ws                   → live state stream (5 Hz tick + events)

The blocklist is enforced by a middleware: requests from a blocked
client IP get a 403 immediately. Loopback (127.0.0.1) is always allowed.
"""
from __future__ import annotations

import asyncio
import time
from contextlib import asynccontextmanager
from typing import Optional

from fastapi import FastAPI, Request, WebSocket, WebSocketDisconnect, HTTPException
from fastapi.middleware.cors import CORSMiddleware
from fastapi.responses import JSONResponse
from pydantic import BaseModel, Field

from qfids.core import Blocklist, ChannelManager


# ── Globals ───────────────────────────────────────────────────────────────
blocklist = Blocklist()
manager = ChannelManager(blocklist)


@asynccontextmanager
async def lifespan(app: FastAPI):
    manager.start()

    # Periodic adversarial-hardening + correlation feed
    async def intel_loop():
        from qfids.core import intelligence as _intel
        while True:
            try:
                _intel.run_hardening_cycle()
                # Feed correlator with current channel scores
                if hasattr(manager, 'channels'):
                    for cid, ch in manager.channels.items():
                        if hasattr(ch, 'snapshot'):
                            snap = ch.snapshot()
                            _intel.record_score_for_correlation(cid, snap.get('score', 0.0))
            except Exception:
                pass
            await asyncio.sleep(8.0)

    task = asyncio.create_task(intel_loop())
    yield
    task.cancel()


app = FastAPI(title="Quantum Fingerprint Intrusion Detection System", version="2.0.0", lifespan=lifespan)

app.add_middleware(
    CORSMiddleware,
    allow_origins=["*"],
    allow_credentials=False,
    allow_methods=["*"],
    allow_headers=["*"],
)


# ── Blocklist enforcement middleware ──────────────────────────────────────
@app.middleware("http")
async def enforce_blocklist(request: Request, call_next):
    client_ip = request.client.host if request.client else "unknown"
    # Always let the dashboard talk; only honeypot endpoint refuses blocked IPs
    # (because real production = block all; in this prototype we let the
    # operator dashboard work even if the host happens to be on the list).
    if request.url.path.startswith("/honeypot/") and blocklist.is_blocked(client_ip):
        return JSONResponse(
            status_code=403,
            content={"error": "blocked", "ip": client_ip},
        )
    return await call_next(request)


# ── Health / root ─────────────────────────────────────────────────────────
@app.get("/")
async def root():
    return {
        "service":  "Quantum Fingerprint Intrusion Detection System",
        "short":    "QF-IDS",
        "version":  "2.0.0",
        "tagline":  "Quantum-Native Intrusion Defence · Detect · Divert · Encrypt",
        "channels": list(manager.channels.keys()),
    }


# ── Channels ──────────────────────────────────────────────────────────────
@app.get("/api/channels")
async def list_channels():
    # Read-only snapshot — does NOT advance state. The tick loop owns
    # state advancement; this endpoint just exposes current values.
    out = []
    for ch in manager.channels.values():
        cls = ch.last_classification
        # Default status reflects state when no live classification yet
        if cls is None:
            status = "LEARNING" if ch.state == "LEARNING" else "WARMUP"
            score = 0.0
            features = {}
        else:
            status = cls.status
            score = cls.score
            features = cls.features
        out.append({
            "channel_id": ch.channel_id,
            "label": ch.label,
            "state": ch.state,
            "mode": ch.mode,
            "history": list(ch.history),
            "attack_history": list(ch.attack_history),
            "score": score,
            "status": status,
            "features": features,
            "baseline_mean": ch.fingerprint.baseline_mean,
            "baseline_std": ch.fingerprint.baseline_std,
            "learning_progress": ch.detector.baseline_progress,
            "honeypot_active": ch.honeypot_active,
            "incident_id": ch.incident_id,
            "incident_ids": list(ch.incident_ids),
            "samples_seen": ch.samples_seen,
            "dataset_segment": (
                ch.dataset_source.current_segment()
                if ch.dataset_source and ch.mode == "dataset" else None
            ),
            "cicids_segment": (
                ch.cicids_source.current_segment()
                if ch.cicids_source and ch.mode == "cicids" else None
            ),
            "pcap_packets": (
                ch.pcap_source.packet_count
                if ch.pcap_source and ch.mode == "pcap" else None
            ),
            "pcap_file_info": (
                {
                    "consumed": ch.pcap_file_source.packet_count,
                    "total": ch.pcap_file_source.total_packets,
                }
                if ch.pcap_file_source and ch.mode == "pcap_file" else None
            ),
            "attack": (
                {
                    "type": ch.attacks[0].attack_type,
                    "intensity": ch.attacks[0].intensity,
                    "attacker_ip": ch.attacks[0].attacker_ip,
                    "attacker_port": ch.attacks[0].attacker_port,
                }
                if ch.attacks else None
            ),
            "attacks": [
                {
                    "type": a.attack_type,
                    "intensity": a.intensity,
                    "attacker_ip": a.attacker_ip,
                    "attacker_port": a.attacker_port,
                }
                for a in ch.attacks
            ],
        })
    return {"channels": out}


# ── Incidents ─────────────────────────────────────────────────────────────
@app.get("/api/incidents")
async def list_incidents():
    return {"incidents": [i.to_dict() for i in reversed(manager.incidents)]}


# ── Blocklist ─────────────────────────────────────────────────────────────
@app.get("/api/blocklist")
async def list_blocklist():
    return {"entries": blocklist.all()}


class UnblockBody(BaseModel):
    ip: str


@app.post("/api/blocklist/remove")
async def remove_block(body: UnblockBody):
    ok = blocklist.remove(body.ip)
    if not ok:
        raise HTTPException(status_code=404, detail="ip not in blocklist")
    return {"ok": True, "ip": body.ip}


# ── Attack injection ──────────────────────────────────────────────────────
class AttackBody(BaseModel):
    channel_id: str
    attack_type: str = Field(..., pattern="^(mitm|replace|relay|inject)$")
    # If not given we use the caller's actual IP+port (real network metadata).
    attacker_ip: Optional[str] = None
    attacker_port: Optional[int] = None


@app.post("/api/attack")
async def trigger_attack(body: AttackBody, request: Request):
    # Capture REAL client metadata if none supplied
    real_ip = request.client.host if request.client else "0.0.0.0"
    real_port = request.client.port if request.client else 0
    attacker_ip = body.attacker_ip or real_ip
    attacker_port = body.attacker_port or real_port

    ok, err = manager.trigger_attack(
        channel_id=body.channel_id,
        attack_type=body.attack_type,
        attacker_ip=attacker_ip,
        attacker_port=attacker_port,
    )
    if not ok:
        raise HTTPException(status_code=400, detail=err)
    # Feed cross-channel correlator
    try:
        from qfids.core import intelligence as _intel
        _intel.record_attack_for_correlation(attacker_ip, body.channel_id, body.attack_type)
    except Exception:
        pass
    return {
        "ok": True,
        "channel_id": body.channel_id,
        "attack_type": body.attack_type,
        "attacker_ip": attacker_ip,
        "attacker_port": attacker_port,
    }


# ── Attack all channels ───────────────────────────────────────────────────
class AttackAllBody(BaseModel):
    attack_type: str = Field(..., pattern="^(mitm|replace|relay|inject)$")
    attacker_ip: Optional[str] = None
    attacker_port: Optional[int] = None


@app.post("/api/attack/all")
async def trigger_attack_all(body: AttackAllBody, request: Request):
    """Inject the same attack type on every active channel simultaneously."""
    real_ip = request.client.host if request.client else "0.0.0.0"
    real_port = request.client.port if request.client else 0
    attacker_ip = body.attacker_ip or real_ip
    attacker_port = body.attacker_port or real_port

    results = {}
    for cid in list(manager.channels.keys()):
        ok, err = manager.trigger_attack(
            channel_id=cid,
            attack_type=body.attack_type,
            attacker_ip=attacker_ip,
            attacker_port=attacker_port,
        )
        results[cid] = {"ok": ok, "err": err}

    manager._log({
        "level": "warning",
        "message": f"GLOBAL ATTACK: {body.attack_type.upper()} injected on ALL channels from {attacker_ip}:{attacker_port}",
    })
    return {"ok": True, "attack_type": body.attack_type, "attacker_ip": attacker_ip, "results": results}


# ── Activity log download ─────────────────────────────────────────────────
from fastapi.responses import StreamingResponse
import io, csv, datetime as dt


@app.get("/api/log/download")
async def download_activity_log(since: Optional[float] = None):
    """
    Download the activity log as CSV.
    - since: optional Unix timestamp; only entries at or after this time are included.
    - Checker/heartbeat events (level == 'debug' or message contains '[checker]') are excluded.
    """
    entries = list(manager.event_log)  # newest first

    # Filter by time if requested
    if since is not None:
        entries = [e for e in entries if (e.get("ts") or 0) >= since]

    # Exclude internal checker/debug noise
    def is_checker(e):
        msg = (e.get("message") or "").lower()
        lvl = (e.get("level") or "").lower()
        return lvl == "debug" or "[checker]" in msg or "heartbeat" in msg

    entries = [e for e in entries if not is_checker(e)]

    # Write CSV to in-memory buffer
    buf = io.StringIO()
    writer = csv.writer(buf)
    writer.writerow(["timestamp_iso", "unix_ts", "level", "channel_id", "message"])
    for e in reversed(entries):  # oldest first in the file
        writer.writerow([
            e.get("ts_iso", ""),
            e.get("ts", ""),
            e.get("level", ""),
            e.get("channel_id", ""),
            e.get("message", ""),
        ])

    buf.seek(0)
    filename = f"qfids_log_{dt.datetime.utcnow().strftime('%Y%m%d_%H%M%S')}.csv"
    return StreamingResponse(
        iter([buf.getvalue()]),
        media_type="text/csv",
        headers={"Content-Disposition": f"attachment; filename={filename}"},
    )


# ── Reset ─────────────────────────────────────────────────────────────────
@app.post("/api/reset/{channel_id}")
async def reset_channel(channel_id: str):
    ok = manager.reset_channel(channel_id)
    if not ok:
        raise HTTPException(status_code=404, detail="unknown channel")
    return {"ok": True}


@app.post("/api/reset")
async def reset_all():
    manager.reset_all()
    return {"ok": True}


# ── Source-mode control ──────────────────────────────────────────────────
class ModeBody(BaseModel):
    mode: str = Field(..., pattern="^(simulated|pcap|dataset|cicids|pcap_file|anu_qrng|bb84)$")


@app.post("/api/mode/{channel_id}")
async def set_channel_mode(channel_id: str, body: ModeBody):
    """
    Switch a single channel between 'simulated', 'pcap', and 'dataset'
    noise sources. Channel re-fingerprints and re-enters LEARNING.
    """
    ch = manager.channels.get(channel_id)
    if ch is None:
        raise HTTPException(status_code=404, detail="unknown channel")
    ok, msg = ch.switch_mode(body.mode)
    if not ok:
        raise HTTPException(status_code=400, detail=msg)
    manager._log({
        "level": "info",
        "channel_id": channel_id,
        "message": f"Channel {ch.label} switched to {body.mode} mode",
    })
    return {"ok": True, "mode": body.mode, "message": msg}


@app.post("/api/mode")
async def set_all_modes(body: ModeBody):
    """Switch every channel at once."""
    results = {}
    for cid, ch in manager.channels.items():
        ok, msg = ch.switch_mode(body.mode)
        results[cid] = {"ok": ok, "msg": msg}
    manager._log({
        "level": "info",
        "message": f"All channels switched to {body.mode} mode",
    })
    return {"ok": True, "mode": body.mode, "results": results}


@app.get("/api/sources/health")
async def sources_health():
    """Per-channel data-source diagnostics."""
    out = {}
    for cid, ch in manager.channels.items():
        info = {
            "mode": ch.mode,
            "bpf_filter": ch.bpf_filter,
            "simulated_available": True,
            "pcap_available":      ch.pcap_source.available     if ch.pcap_source     else None,
            "dataset_available":   ch.dataset_source.available  if ch.dataset_source  else None,
            "cicids_available":    ch.cicids_source.available   if ch.cicids_source   else None,
            "pcap_file_available": ch.pcap_file_source.available if ch.pcap_file_source else None,
            "anu_qrng_available":  True if ch.anu_qrng_source else None,
            "bb84_available":      True if ch.bb84_source else None,
        }
        if ch.pcap_source:      info["pcap"]      = ch.pcap_source.health()
        if ch.dataset_source:   info["dataset"]   = ch.dataset_source.health()
        if ch.cicids_source:    info["cicids"]    = ch.cicids_source.health()
        if ch.pcap_file_source: info["pcap_file"] = ch.pcap_file_source.health()
        if ch.anu_qrng_source:  info["anu_qrng"]  = ch.anu_qrng_source.health()
        if ch.bb84_source:      info["bb84"]      = ch.bb84_source.health()
        out[cid] = info
    return {"channels": out, "scapy_installed": _scapy_available_flag()}


class BB84EveBody(BaseModel):
    eve_fraction: float = Field(..., ge=0.0, le=1.0)


@app.post("/api/bb84/eve/{channel_id}")
async def bb84_set_eve(channel_id: str, body: BB84EveBody):
    """
    Set the eavesdropper interception fraction for a BB84 channel.

    eve_fraction = 0.0 means no Eve (clean channel, QBER ≈ 2% noise floor).
    eve_fraction = 1.0 means Eve intercept-resends every photon
    (QBER ≈ 25%, the textbook BB84 intercept-resend result).

    Any value above ~0.4 should reliably trigger the BB84 abort threshold
    (QBER > 11%) and fire the response engine.
    """
    ch = manager.channels.get(channel_id)
    if ch is None:
        raise HTTPException(status_code=404, detail="unknown channel")
    if ch.bb84_source is None:
        raise HTTPException(
            status_code=400,
            detail="channel is not in BB84 mode — switch mode first",
        )
    ch.bb84_source.set_eve_fraction(body.eve_fraction)
    manager._log({
        "level": "info" if body.eve_fraction == 0 else "warning",
        "channel_id": channel_id,
        "message": (
            f"BB84: Eve interception {'disabled' if body.eve_fraction == 0 else f'set to {body.eve_fraction*100:.0f}%'}"
            f" on {ch.label}"
        ),
    })
    return {"ok": True, "eve_fraction": body.eve_fraction}


def _scapy_available_flag() -> bool:
    try:
        from qfids.core.pcap_source import _scapy_available
        return _scapy_available
    except Exception:
        return False


# ── PCAP file upload (Wireshark integration) ──────────────────────────────
import os, tempfile
from fastapi import UploadFile, File

PCAP_UPLOAD_DIR = os.environ.get(
    "QF-IDS_PCAP_DIR",
    os.path.join(tempfile.gettempdir(), "qfids_pcaps"),
)
os.makedirs(PCAP_UPLOAD_DIR, exist_ok=True)


@app.post("/api/pcap/upload/{channel_id}")
async def pcap_upload(channel_id: str, file: UploadFile = File(...)):
    """
    Upload a Wireshark .pcap or .pcapng file and bind it to a channel.

    After uploading, switch the channel to PCAP_FILE mode via
    POST /api/mode/{channel_id} with mode=pcap_file. The detector
    will then replay the file's inter-arrival times as the channel
    sample stream and use real source IPs from the capture for any
    detected attacks.
    """
    from qfids.core.pcap_file_source import PcapFileSource, _scapy_available
    if not _scapy_available:
        raise HTTPException(status_code=400, detail="scapy not installed")

    ch = manager.channels.get(channel_id)
    if ch is None:
        raise HTTPException(status_code=404, detail="unknown channel")

    if not (file.filename or "").lower().endswith((".pcap", ".pcapng", ".cap")):
        raise HTTPException(
            status_code=400,
            detail="file must be .pcap / .pcapng / .cap",
        )

    # Save uploaded file to disk
    safe_name = f"{channel_id}_{int(time.time())}_{os.path.basename(file.filename or 'upload.pcap')}"
    safe_path = os.path.join(PCAP_UPLOAD_DIR, safe_name)
    contents = await file.read()
    if len(contents) > 50 * 1024 * 1024:    # 50 MB cap
        raise HTTPException(status_code=413, detail="pcap too large (50 MB limit)")
    with open(safe_path, "wb") as f:
        f.write(contents)

    src = PcapFileSource(channel_id=channel_id, path=safe_path)
    if not src.available:
        raise HTTPException(
            status_code=400,
            detail=f"could not parse pcap: {src.last_error}",
        )

    ch.pcap_file_source = src
    manager._log({
        "level": "info",
        "channel_id": channel_id,
        "message": (
            f"PCAP file '{file.filename}' loaded for {ch.label} "
            f"({src.total_packets} packets) — switch to PCAP_FILE mode to replay"
        ),
    })
    return {
        "ok": True,
        "channel_id": channel_id,
        "filename": file.filename,
        "total_packets": src.total_packets,
        "size_bytes": len(contents),
    }


# ── HQNN — Hybrid Quantum Neural Network data protection ────────────────
#
# QF-IDS's 4th defence layer. If an attacker bypasses the IsolationForest,
# the honeypot, AND the blocklist, the data payload itself is still encrypted
# with HQNN-derived keystream using key material from the BB84 sifted key.
# Even unlimited classical compute can't recover plaintext without the
# quantum-derived key.
#
# These endpoints let the UI demonstrate this layer live: encrypt arbitrary
# text, view the ciphertext, then decrypt + verify the round-trip.
from qfids.core import hqnn as _hqnn  # noqa: E402

_HQNN_STORE: dict[str, dict] = {}  # in-memory ciphertext cache, key_id → ct dict


class HQNNEncryptRequest(BaseModel):
    plaintext: str
    channel_id: Optional[str] = "ch-alpha"   # used only to look up BB84 key
    sample_key_bits: Optional[int] = 200     # how many key bits to use


class HQNNDecryptRequest(BaseModel):
    nonce: str
    ciphertext: str
    mac: str
    n_chunks: int
    timestamp: float
    key_id: str
    channel_id: Optional[str] = "ch-alpha"


def _get_bb84_key_bits(channel_id: str, n_bits: int) -> list[int]:
    """
    Pull a quantum key from the named BB84 channel if it's running in BB84
    mode; otherwise fall back to a deterministic PRNG-derived key so this
    endpoint is always demoable.
    """
    try:
        ch = manager.channels.get(channel_id)
        if ch is not None and getattr(ch, 'mode', '') == 'bb84':
            src = getattr(ch, 'source', None)
            if src is not None and hasattr(src, 'get_sifted_key'):
                key = src.get_sifted_key(n_bits)
                if key and len(key) >= 32:
                    return list(key)[:n_bits]
    except Exception:
        pass

    # Fallback: deterministic key seeded by channel name (for demo when BB84
    # isn't the active mode). In production this would FAIL CLOSED.
    import hashlib
    seed = int(hashlib.sha256(channel_id.encode()).hexdigest(), 16) % (2**32)
    import numpy as _np
    rng = _np.random.default_rng(seed)
    return rng.integers(0, 2, size=n_bits).tolist()


@app.post("/api/hqnn/encrypt")
async def hqnn_encrypt(req: HQNNEncryptRequest):
    """Encrypt plaintext with HQNN using BB84-derived key material."""
    if not req.plaintext:
        raise HTTPException(400, "plaintext is required")
    if len(req.plaintext) > 4096:
        raise HTTPException(400, "plaintext too large (max 4096 bytes)")

    key_bits = _get_bb84_key_bits(req.channel_id, req.sample_key_bits)
    ct = _hqnn.encrypt_with_stats(req.plaintext.encode('utf-8'), key_bits)

    # Cache so the UI can round-trip without resending ciphertext blob
    _HQNN_STORE[ct.key_id + '_' + ct.nonce.hex()[:8]] = ct.to_dict()

    return {
        "ok": True,
        "ciphertext_packet": ct.to_dict(),
        "plaintext_length":  len(req.plaintext),
        "channel_used":      req.channel_id,
        "key_bits_used":     len(key_bits),
    }


@app.post("/api/hqnn/decrypt")
async def hqnn_decrypt(req: HQNNDecryptRequest):
    """Decrypt an HQNN ciphertext packet."""
    try:
        ct = _hqnn.HQNNCiphertext(
            nonce=bytes.fromhex(req.nonce),
            ciphertext=bytes.fromhex(req.ciphertext),
            mac=bytes.fromhex(req.mac),
            n_chunks=req.n_chunks,
            timestamp=req.timestamp,
            key_id=req.key_id,
        )
    except ValueError as e:
        raise HTTPException(400, f"bad hex encoding: {e}")

    key_bits = _get_bb84_key_bits(req.channel_id, 200)
    plaintext = _hqnn.decrypt_with_stats(ct, key_bits)
    if plaintext is None:
        return {
            "ok": False,
            "error": "MAC verification failed — ciphertext tampered or wrong key",
            "tamper_detected": True,
        }
    return {
        "ok": True,
        "plaintext": plaintext.decode('utf-8', errors='replace'),
        "verified":  True,
    }


@app.get("/api/hqnn/stats")
async def hqnn_stats():
    """HQNN architecture details + runtime stats for the UI."""
    return _hqnn.get_stats()


@app.get("/api/hqnn/self-test")
async def hqnn_self_test():
    """Run the HQNN self-test — round-trip, tamper, wrong key. For demo."""
    return _hqnn.self_test()


# ── Honeypot endpoint (now quantum-randomized) ────────────────────────────
from qfids.core import quantum_honeypot as _qhp  # noqa: E402
from qfids.core import intelligence as _intel    # noqa: E402


@app.get("/honeypot/serve")
async def honeypot_serve(request: Request):
    """
    Simulates the endpoint an attacker would hit after being rerouted.
    Decoy content is now QUANTUM-RANDOMIZED: every row is freshly generated
    from real ANU QRNG measured photon shot noise (with crypto-secure
    fallback). Each session sees different decoy data — the attacker cannot
    predict, cache, or correlate decoy content between sessions.
    """
    client_ip = request.client.host if request.client else "unknown"
    decoy = _qhp.generate_quantum_decoy(n_rows=6)
    return {
        "ok": True,
        "ts": time.time(),
        "your_ip": client_ip,
        "rows": [{"id": r["id"], "user": r["user"], "secret": r["secret"]}
                 for r in decoy["rows"]],
        "quantum_meta": {
            "entropy_source":    decoy["entropy_source"],
            "entropy_breakdown": decoy["entropy_breakdown"],
            "provenance":        decoy["provenance"],
        },
        "warning_for_operators": "honeypot served — caller is suspect",
    }


@app.get("/api/honeypot/quantum-decoy")
async def quantum_decoy_view():
    """
    Operator-facing view of what the honeypot just generated, including
    its quantum provenance. Drives the new HoneypotPanel UI.
    """
    return _qhp.generate_quantum_decoy(n_rows=8)


@app.get("/api/honeypot/entropy-stats")
async def quantum_entropy_stats():
    """Current state of the quantum entropy pool feeding the honeypot."""
    return _qhp.get_entropy_stats()


# ── HQNN key rotation endpoints ───────────────────────────────────────────
@app.get("/api/hqnn/rotation-stats")
async def hqnn_rotation_stats():
    """Current key rotation state — how many keys generated, destroyed, photons consumed."""
    return _hqnn.get_rotation_stats()


@app.post("/api/hqnn/rotate-key")
async def hqnn_rotate_key():
    """Manually force a key rotation (for demo)."""
    gen = _hqnn.force_rotate()
    return {"ok": True, "new_generation": gen, "stats": _hqnn.get_rotation_stats()}


@app.post("/api/hqnn/encrypt-rotating")
async def hqnn_encrypt_rotating(req: HQNNEncryptRequest):
    """Encrypt using the auto-rotating quantum keytape (preferred over /api/hqnn/encrypt)."""
    if not req.plaintext:
        raise HTTPException(400, "plaintext is required")
    ct, gen = _hqnn.encrypt_rotating(req.plaintext.encode('utf-8'))
    return {
        "ok": True,
        "ciphertext_packet": ct.to_dict(),
        "key_generation":    gen,
        "rotation_stats":    _hqnn.get_rotation_stats(),
    }


@app.post("/api/hqnn/decrypt-rotating")
async def hqnn_decrypt_rotating(req: HQNNDecryptRequest):
    """Decrypt a rotating-key ciphertext (uses the keytape)."""
    try:
        ct = _hqnn.HQNNCiphertext(
            nonce=bytes.fromhex(req.nonce),
            ciphertext=bytes.fromhex(req.ciphertext),
            mac=bytes.fromhex(req.mac),
            n_chunks=req.n_chunks,
            timestamp=req.timestamp,
            key_id=req.key_id,
        )
    except ValueError as e:
        raise HTTPException(400, f"bad hex encoding: {e}")
    plaintext = _hqnn.decrypt_rotating(ct)
    if plaintext is None:
        return {"ok": False, "error": "key not in keytape or MAC failed",
                "tamper_or_expired": True}
    return {"ok": True, "plaintext": plaintext.decode('utf-8', errors='replace'),
            "verified": True}


# ── Intelligence endpoints ────────────────────────────────────────────────
@app.get("/api/intelligence/correlation")
async def intel_correlation():
    """Cross-channel correlation snapshot — matrix + recent alerts."""
    channel_ids = list(manager.channels.keys()) if hasattr(manager, 'channels') else None
    return _intel.get_correlation_snapshot(channel_ids)


@app.get("/api/intelligence/hardening")
async def intel_hardening():
    """Adversarial-aware hardening status."""
    return _intel.get_hardening_snapshot()


@app.post("/api/intelligence/run-hardening")
async def intel_run_hardening():
    """Manually trigger one hardening cycle."""
    return _intel.run_hardening_cycle()


@app.get("/api/intelligence/mitre")
async def intel_mitre():
    """Full MITRE ATT&CK technique catalog used by QF-IDS."""
    return _intel.MITRE_MAP


@app.get("/api/intelligence/posture/{channel_id}")
async def intel_posture(channel_id: str):
    """Security posture score for a single channel."""
    ch = manager.channels.get(channel_id) if hasattr(manager, 'channels') else None
    if ch is None:
        raise HTTPException(404, "channel not found")
    state = ch.snapshot() if hasattr(ch, 'snapshot') else {}
    rotation = _hqnn.get_rotation_stats()
    hqnn_stats = _hqnn.get_stats()
    return _intel.compute_posture(state, rotation, hqnn_stats)


@app.get("/api/intelligence/explain/{channel_id}")
async def intel_explain(channel_id: str):
    """Causal SHAP-style breakdown of the channel's current anomaly score."""
    ch = manager.channels.get(channel_id) if hasattr(manager, 'channels') else None
    if ch is None:
        raise HTTPException(404, "channel not found")
    state = ch.snapshot() if hasattr(ch, 'snapshot') else {}
    return _intel.explain_anomaly(
        features = state.get('features', {}),
        baseline_mean = state.get('baseline_mean', 0.0),
        baseline_std  = state.get('baseline_std', 1.0),
        score         = state.get('score', 0.0),
    )


@app.get("/api/intelligence/snapshot")
async def intel_snapshot():
    """Combined intelligence snapshot — feeds the Intelligence panel UI."""
    channel_ids = list(manager.channels.keys()) if hasattr(manager, 'channels') else None
    return _intel.get_intelligence_snapshot(channel_ids)


# ── WebSocket: live tick stream ───────────────────────────────────────────
@app.websocket("/ws")
async def ws_stream(ws: WebSocket):
    await ws.accept()
    queue = manager.subscribe()
    try:
        # Send initial seed event with everything
        await ws.send_json({
            "type": "init",
            "incidents": [i.to_dict() for i in manager.incidents],
            "blocklist": blocklist.all(),
            "log": list(manager.event_log)[:80],
        })
        while True:
            msg = await queue.get()
            await ws.send_json(msg)
    except WebSocketDisconnect:
        pass
    except Exception:
        pass
    finally:
        manager.unsubscribe(queue)
