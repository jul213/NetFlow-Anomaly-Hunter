#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
NetFlow-Anomaly-Hunter: Flow-state tracker & network anomaly detector.
Hook: kprobe/tcp_v4_connect + stateful flow analysis in userspace.
"""

from bcc import BPF
from collections import defaultdict, deque
import argparse
import datetime
import json
import os
import signal
import socket
import struct
import time

PUERTOS_BASE = {22, 53, 80, 443, 8080, 8443}
PUERTOS_ALTO_RIESGO = {1337, 4444, 6667, 6697, 9001, 31337}
VENTANA_SEGUNDOS = 10.0
UMBRAL_RAFAGA = 5
UMBRAL_DISPERSION_PUERTOS = 4

bpf_source = """
#include <uapi/linux/ptrace.h>
#include <uapi/linux/in.h>
#include <linux/sched.h>
#include <linux/socket.h>
#include <net/sock.h>

struct net_flow_evt_t {
    u32 pid;
    u32 ppid;
    u32 uid;
    u32 daddr;
    u16 dport;
    char comm[TASK_COMM_LEN];
};

BPF_PERF_OUTPUT(net_flow_events);

int on_tcp_v4_connect(struct pt_regs *ctx, struct sock *sk, struct sockaddr *uaddr) {
    if (sk == NULL || uaddr == NULL) {
        return 0;
    }

    sa_family_t family = 0;
    bpf_probe_read_kernel(&family, sizeof(family), &uaddr->sa_family);
    if (family != AF_INET) {
        return 0;
    }

    struct sockaddr_in *sin = (struct sockaddr_in *)uaddr;
    u32 daddr = 0;
    u16 dport = 0;
    bpf_probe_read_kernel(&daddr, sizeof(daddr), &sin->sin_addr.s_addr);
    bpf_probe_read_kernel(&dport, sizeof(dport), &sin->sin_port);

    if (daddr == 0 || dport == 0) {
        return 0;
    }

    struct task_struct *task = (struct task_struct *)bpf_get_current_task();
    struct task_struct *parent = NULL;
    u32 ppid = 0;
    bpf_probe_read_kernel(&parent, sizeof(parent), &task->real_parent);
    if (parent != NULL) {
        bpf_probe_read_kernel(&ppid, sizeof(ppid), &parent->tgid);
    }

    struct net_flow_evt_t evt = {};
    evt.pid = bpf_get_current_pid_tgid() >> 32;
    evt.ppid = ppid;
    evt.uid = bpf_get_current_uid_gid() & 0xFFFFFFFF;
    evt.daddr = daddr;
    evt.dport = dport;
    bpf_get_current_comm(&evt.comm, sizeof(evt.comm));

    net_flow_events.perf_submit(ctx, &evt, sizeof(evt));
    return 0;
}
"""


class FlowTracker:
    """Rastrea estado por flujo y detecta ráfagas o dispersión de puertos."""

    def __init__(
        self,
        window_sec: float = VENTANA_SEGUNDOS,
        burst_limit: int = UMBRAL_RAFAGA,
        spread_limit: int = UMBRAL_DISPERSION_PUERTOS,
    ):
        self.window_sec = window_sec
        self.burst_limit = burst_limit
        self.spread_limit = spread_limit
        self.flows = {}
        self.recent_by_proc = defaultdict(deque)

    def _podar_ventana(self, dq: deque, ahora: float):
        while dq and (ahora - dq[0][0]) > self.window_sec:
            dq.popleft()

    def evaluar(
        self,
        ahora: float,
        pid: int,
        uid: int,
        proceso: str,
        ip_dst: str,
        puerto_dst: int,
    ) -> tuple[str, list[str], dict]:
        clave_flujo = (proceso, ip_dst, puerto_dst)
        if clave_flujo not in self.flows:
            self.flows[clave_flujo] = {
                "proceso": proceso,
                "ip_destino": ip_dst,
                "puerto_destino": puerto_dst,
                "uid": uid,
                "total_conexiones": 0,
                "alertas": 0,
                "primera_vez": ahora,
                "ultima_vez": ahora,
            }

        flujo = self.flows[clave_flujo]
        flujo["total_conexiones"] += 1
        flujo["ultima_vez"] = ahora
        flujo["uid"] = uid

        dq = self.recent_by_proc[proceso]
        dq.append((ahora, ip_dst, puerto_dst))
        self._podar_ventana(dq, ahora)

        rafaga_flujo = sum(1 for t, ip, pt in dq if ip == ip_dst and pt == puerto_dst)
        puertos_unicos_ventana = len({pt for _, _, pt in dq})

        motivos = []
        severidad = "INFO"

        if puerto_dst in PUERTOS_ALTO_RIESGO:
            severidad = "CRITICO"
            motivos.append(f"puerto_alto_riesgo:{puerto_dst}")

        if rafaga_flujo >= self.burst_limit:
            severidad = "CRITICO"
            motivos.append(f"rafaga_flujo:{rafaga_flujo}/{int(self.window_sec)}s")

        if puertos_unicos_ventana >= self.spread_limit:
            if severidad != "CRITICO":
                severidad = "ALERTA"
            motivos.append(f"dispersion_puertos:{puertos_unicos_ventana}/{int(self.window_sec)}s")

        if puerto_dst not in PUERTOS_BASE and not motivos:
            severidad = "ALERTA"
            motivos.append(f"puerto_no_base:{puerto_dst}")

        if not motivos:
            motivos.append("flujo_base_normal")

        if severidad != "INFO":
            flujo["alertas"] += 1

        metricas = {
            "total_flujo": flujo["total_conexiones"],
            "rafaga_ventana": rafaga_flujo,
            "puertos_unicos_ventana": puertos_unicos_ventana,
        }
        return severidad, motivos, metricas


def decodificar_ipv4(raw_u32: int) -> str:
    return socket.inet_ntoa(struct.pack("<I", raw_u32))


def decodificar_puerto(raw_u16: int) -> int:
    return socket.ntohs(raw_u16)


def parse_args():
    parser = argparse.ArgumentParser(description="NetFlow-Anomaly-Hunter flow monitor")
    parser.add_argument("--solo-anomalias", action="store_true", help="Muestra solo eventos ALERTA o CRITICO")
    parser.add_argument("--log-file", type=str, default=None, help="Guarda eventos en JSON Lines (.jsonl)")
    parser.add_argument("--report-file", type=str, default=None, help="Exporta resumen de flujos al salir (.json)")
    return parser.parse_args()


def main():
    args = parse_args()
    tracker = FlowTracker()
    self_pid = os.getpid()
    stop_flag = False

    log_fp = None
    if args.log_file:
        carpeta = os.path.dirname(args.log_file)
        if carpeta:
            os.makedirs(carpeta, exist_ok=True)
        log_fp = open(args.log_file, "a", encoding="utf-8")

    def on_event(cpu, data, size):
        evt = bpf["net_flow_events"].event(data)
        pid = int(evt.pid)
        ppid = int(evt.ppid)
        if pid == self_pid or ppid == self_pid:
            return

        ahora = time.monotonic()
        iso_ts = datetime.datetime.now(datetime.timezone.utc).isoformat()
        uid = int(evt.uid)
        proceso = evt.comm.decode("utf-8", "ignore") or "<desconocido>"
        ip_dst = decodificar_ipv4(int(evt.daddr))
        puerto_dst = decodificar_puerto(int(evt.dport))

        sev, motivos, metricas = tracker.evaluar(ahora, pid, uid, proceso, ip_dst, puerto_dst)
        if args.solo_anomalias and sev == "INFO":
            return

        motivos_str = ", ".join(motivos)
        linea = (
            f"[{sev}] {iso_ts} | {proceso} (PID {pid}/PPID {ppid}, UID {uid}) -> "
            f"{ip_dst}:{puerto_dst} | flow_total={metricas['total_flujo']} "
            f"burst={metricas['rafaga_ventana']} spread={metricas['puertos_unicos_ventana']} | {motivos_str}"
        )
        print(linea, flush=True)

        if log_fp is not None:
            payload = {
                "ts": iso_ts,
                "severidad": sev,
                "pid": pid,
                "ppid": ppid,
                "uid": uid,
                "proceso": proceso,
                "destino": f"{ip_dst}:{puerto_dst}",
                "metricas": metricas,
                "anomalias": motivos,
            }
            log_fp.write(json.dumps(payload, ensure_ascii=False) + "\n")
            log_fp.flush()

    def handle_sig(signum, frame):
        nonlocal stop_flag
        stop_flag = True

    signal.signal(signal.SIGINT, handle_sig)
    signal.signal(signal.SIGTERM, handle_sig)

    print("=== NETFLOW-ANOMALY-HUNTER (FLOW & BURST ENGINE) ===")
    print("[*] Cargando kprobe/tcp_v4_connect...")
    bpf = BPF(text=bpf_source)
    bpf.attach_kprobe(event="tcp_v4_connect", fn_name="on_tcp_v4_connect")
    bpf["net_flow_events"].open_perf_buffer(on_event)
    print("[+] Motor de flujos activo. Pulsa Ctrl+C para generar resumen y salir.\n")

    try:
        while not stop_flag:
            bpf.perf_buffer_poll(timeout=200)
    finally:
        resumen = sorted(
            tracker.flows.values(),
            key=lambda item: (item["alertas"], item["total_conexiones"]),
            reverse=True,
        )[:10]
        print("\n--- TOP FLUJOS OBSERVADOS ---")
        for item in resumen:
            print(
                f"  {item['proceso']} -> {item['ip_destino']}:{item['puerto_destino']} "
                f"| total={item['total_conexiones']} | alertas={item['alertas']}"
            )

        if args.report_file:
            rep_dir = os.path.dirname(args.report_file)
            if rep_dir:
                os.makedirs(rep_dir, exist_ok=True)
            with open(args.report_file, "w", encoding="utf-8") as fp:
                json.dump(resumen, fp, indent=2, ensure_ascii=False)
            print(f"[+] Resumen guardado en {args.report_file}")

        if log_fp is not None:
            log_fp.close()
        os._exit(0)


if __name__ == "__main__":
    main()