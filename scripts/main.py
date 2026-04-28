import pandas as pd
import numpy as np
import time
import subprocess
import os
import re
import matplotlib.pyplot as plt
import matplotlib.gridspec as gridspec
import seaborn as sns
from pyroute2 import IPRoute
from datetime import datetime

# ─── Rutas ────────────────────────────────────────────────────────────────────
PATH_DATA  = "data"
PATH_PLOTS = "plots"
PATH_LOGS  = "logs"

for folder in [PATH_DATA, PATH_PLOTS, PATH_LOGS]:
    os.makedirs(folder, exist_ok=True)


# ─── Helpers de métricas de red ───────────────────────────────────────────────

def _get_tcp_retransmits() -> int:
    """Lee el acumulado global de retransmisiones TCP desde /proc/net/netstat."""
    try:
        with open("/proc/net/netstat") as f:
            lines = f.read().splitlines()
        # Busca la línea TcpExt y su par de valores
        for i, line in enumerate(lines):
            if line.startswith("TcpExt:") and i + 1 < len(lines):
                keys   = line.split()
                values = lines[i + 1].split()
                idx = keys.index("TCPRetransFail") if "TCPRetransFail" in keys else None
                # Alternativa más común
                if idx is None and "RetransSegs" in keys:
                    idx = keys.index("RetransSegs")
                if idx:
                    return int(values[idx])
    except Exception:
        pass
    # Fallback: leer de /proc/net/snmp
    try:
        with open("/proc/net/snmp") as f:
            content = f.read()
        match = re.search(r"Tcp:.*?\nTcp:\s+\S+\s+\S+\s+\S+\s+\S+\s+\S+\s+\S+\s+\S+\s+\S+\s+\S+\s+\S+\s+\S+\s+(\d+)", content, re.S)
        if match:
            return int(match.group(1))
    except Exception:
        pass
    return 0


def _parse_openssl_output(stderr: str, stdout: str):
    """
    Extrae del output de openssl s_client:
      - handshake_ms : tiempo de negociación (ms)
      - ctrl_bytes   : bytes de registros TLS de control (Handshake + Alert + ChangeCipherSpec)
      - data_bytes   : bytes de datos de aplicación recibidos
    Devuelve (handshake_ms, ctrl_bytes, data_bytes).
    """
    handshake_ms = np.nan
    ctrl_bytes   = 0
    data_bytes   = 0

    # --- Handshake latency: openssl imprime "---" y luego "SSL handshake has read X bytes"
    # Con -trace se obtiene timing por mensaje; sin él usamos la línea de resumen.
    hs_match = re.search(r"SSL handshake has read (\d+) bytes and written (\d+) bytes", stderr)
    if hs_match:
        ctrl_bytes = int(hs_match.group(1)) + int(hs_match.group(2))

    # bytes útiles: buscamos Content-Length o el cuerpo HTTP de -www
    cl_match = re.search(r"Content-Length:\s*(\d+)", stdout, re.I)
    if cl_match:
        data_bytes = int(cl_match.group(1))
    elif stdout:
        data_bytes = max(len(stdout.encode()), 1)

    # Handshake timing estimado: openssl no lo imprime directamente sin -trace,
    # así que lo medimos por separado con una segunda llamada liviana (ver measure_connection).
    return handshake_ms, ctrl_bytes, data_bytes


# ─── Clase principal ──────────────────────────────────────────────────────────

class ExperimentManager:
    def __init__(self, interface="lo"):
        self.ip = IPRoute()
        try:
            self.interface = self.ip.link_lookup(ifname=interface)[0]
        except Exception as e:
            print(f"Error: Interfaz {interface} no encontrada: {e}")
            exit(1)
        self.results = []

    # ── Red ──────────────────────────────────────────────────────────────────

    def set_network(self, latency, loss, jitter=0):
        self.clear_network()
        self.ip.tc("add", "netem", self.interface,
                   handle="1:",
                   delay=int(latency) * 1000,
                   jitter=int(jitter) * 1000,
                   loss=int(loss),
                   distribution="normal")

    def clear_network(self):
        try:
            self.ip.tc("del", "netem", self.interface, handle="1:")
        except Exception:
            pass

    # ── Servidor ─────────────────────────────────────────────────────────────

    def start_openssl_server(self, version, cert_type, port=4433):
        cert_file = f"certs/cert_{cert_type}.pem"
        key_file  = f"certs/key_{cert_type}.pem"
        tls_flag  = "-tls1_2" if version == "TLS1.2" else "-tls1_3"
        cmd = [
            "openssl", "s_server",
            "-accept", str(port),
            "-cert", cert_file, "-key", key_file,
            tls_flag, "-www", "-quiet"
        ]
        return subprocess.Popen(cmd, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)

    # ── Medición ──────────────────────────────────────────────────────────────

    def measure_connection(self, version, port=4433):
        """
        Retorna un dict con:
          tte_ms          – tiempo total de conexión (SYN → primer dato cifrado)
          handshake_ms    – latencia del handshake TLS
          overhead_ratio  – bytes control / bytes útiles
          retrans_count   – retransmisiones TCP durante el handshake
          success         – 1 si exitoso, 0 si timeout/error
        """
        tls_flag = "-tls1_2" if version == "TLS1.2" else "-tls1_3"

        # Snapshot de retransmisiones antes
        retrans_before = _get_tcp_retransmits()

        # ── Medición TTE total ────────────────────────────────────────────────
        cmd_full = (
            f"timeout 5s openssl s_client "
            f"-connect localhost:{port} {tls_flag} "
            f"-brief < /dev/null"
        )
        t0 = time.perf_counter()
        proc_full = subprocess.run(cmd_full, shell=True, capture_output=True, text=True)
        tte_ms = (time.perf_counter() - t0) * 1000
        success = 1 if proc_full.returncode == 0 else 0
        if not success:
            tte_ms = np.nan

        # ── Handshake latency (solo negociación, sin transferencia HTTP) ──────
        cmd_hs = (
            f"timeout 5s openssl s_client "
            f"-connect localhost:{port} {tls_flag} "
            f"-no_ticket -sess_out /dev/null < /dev/null"
        )
        t1 = time.perf_counter()
        proc_hs = subprocess.run(cmd_hs, shell=True, capture_output=True, text=True)
        handshake_ms = (time.perf_counter() - t1) * 1000 if proc_hs.returncode == 0 else np.nan

        # ── Bytes de control y útiles ─────────────────────────────────────────
        _, ctrl_bytes, data_bytes = _parse_openssl_output(
            proc_full.stderr, proc_full.stdout
        )
        if data_bytes > 0 and ctrl_bytes > 0:
            overhead_ratio = ctrl_bytes / data_bytes
        else:
            overhead_ratio = np.nan

        # ── Retransmisiones durante el handshake ──────────────────────────────
        retrans_after = _get_tcp_retransmits()
        retrans_count = max(retrans_after - retrans_before, 0)

        return {
            "tte_ms":         tte_ms,
            "handshake_ms":   handshake_ms,
            "overhead_ratio": overhead_ratio,
            "retrans_count":  retrans_count,
            "success":        success,
        }


# ─── Generación de gráficas ───────────────────────────────────────────────────

def generate_plots(df: pd.DataFrame, timestamp: str):
    sns.set_theme(style="whitegrid", font_scale=1.1)
    palette_v = {"TLS1.2": "#E07B39", "TLS1.3": "#3A86FF"}

    # ── 1. Comparativa TTE: barras por latencia configurada y pérdida ─────────
    g = sns.catplot(
        data=df, kind="bar",
        x="latency_cfg", y="tte_ms", hue="version",
        col="loss_pct", palette=palette_v, alpha=.85, height=4, aspect=1.1,
        errorbar="sd", capsize=.1
    )
    g.set_axis_labels("Latencia Configurada (ms)", "TTE (ms)")
    g.set_titles("Pérdida: {col_name}%")
    g.fig.suptitle("TTE por Condición de Red y Versión TLS", y=1.02, fontweight="bold")
    g.savefig(f"{PATH_PLOTS}/1_tte_comparativa_{timestamp}.png", bbox_inches="tight", dpi=150)
    plt.close("all")

    # ── 2. Impacto del certificado en el handshake (boxplot) ──────────────────
    fig, ax = plt.subplots(figsize=(9, 5))
    sns.boxplot(data=df, x="cert_type", y="handshake_ms", hue="version",
                palette=palette_v, ax=ax, width=0.5, flierprops=dict(marker="o", ms=3))
    ax.set_title("Impacto del Tamaño del Certificado en el Handshake", fontweight="bold")
    ax.set_xlabel("Tipo de Certificado")
    ax.set_ylabel("Handshake Latency (ms)")
    fig.savefig(f"{PATH_PLOTS}/2_handshake_cert_{timestamp}.png", bbox_inches="tight", dpi=150)
    plt.close("all")

    # ── 3. Heatmap: Handshake Latency media — Latencia × Pérdida ─────────────
    fig, axes = plt.subplots(1, 2, figsize=(14, 5))
    for ax, ver in zip(axes, ["TLS1.2", "TLS1.3"]):
        pivot = (df[df.version == ver]
                 .groupby(["latency_cfg", "loss_pct"])["handshake_ms"]
                 .mean()
                 .unstack("loss_pct"))
        sns.heatmap(pivot, ax=ax, cmap="YlOrRd", annot=True, fmt=".0f",
                    linewidths=.5, cbar_kws={"label": "ms"})
        ax.set_title(f"{ver} — Handshake Latency media (ms)", fontweight="bold")
        ax.set_xlabel("Pérdida de Paquetes (%)")
        ax.set_ylabel("Latencia Configurada (ms)")
    fig.suptitle("Heatmap: Handshake Latency", fontsize=14, fontweight="bold")
    fig.savefig(f"{PATH_PLOTS}/3_heatmap_handshake_{timestamp}.png", bbox_inches="tight", dpi=150)
    plt.close("all")

    # ── 4. Retransmissions vs. packet loss, por versión ───────────────────────
    fig, ax = plt.subplots(figsize=(9, 5))
    retrans_agg = (df.groupby(["loss_pct", "version"])["retrans_count"]
                   .mean().reset_index())
    sns.lineplot(data=retrans_agg, x="loss_pct", y="retrans_count", hue="version",
                 palette=palette_v, marker="o", linewidth=2.2, ax=ax)
    ax.set_title("Retransmisiones TCP vs. Pérdida de Paquetes", fontweight="bold")
    ax.set_xlabel("Pérdida de Paquetes (%)")
    ax.set_ylabel("Retransmisiones promedio")
    ax.legend(title="Versión TLS")
    fig.savefig(f"{PATH_PLOTS}/4_retrans_vs_loss_{timestamp}.png", bbox_inches="tight", dpi=150)
    plt.close("all")

    # ── 5. Success Rate por condición de red ──────────────────────────────────
    sr = (df.groupby(["latency_cfg", "loss_pct", "version"])["success"]
          .mean().mul(100).reset_index()
          .rename(columns={"success": "success_rate"}))
    g2 = sns.catplot(
        data=sr, kind="bar",
        x="loss_pct", y="success_rate", hue="version",
        col="latency_cfg", palette=palette_v, alpha=.85,
        height=4, aspect=1.0, ylim=(0, 105)
    )
    g2.set_axis_labels("Pérdida (%)", "Tasa de Éxito (%)")
    g2.set_titles("Latencia: {col_name} ms")
    g2.fig.suptitle("Success Rate por Condición de Red", y=1.02, fontweight="bold")
    g2.savefig(f"{PATH_PLOTS}/5_success_rate_{timestamp}.png", bbox_inches="tight", dpi=150)
    plt.close("all")

    # ── 6. Overhead Ratio vs. Latencia configurada (scatter + regresión) ──────
    fig, axes = plt.subplots(1, 2, figsize=(13, 5), sharey=True)
    for ax, ver in zip(axes, ["TLS1.2", "TLS1.3"]):
        sub = df[df.version == ver].dropna(subset=["overhead_ratio"])
        sns.scatterplot(data=sub, x="latency_cfg", y="overhead_ratio",
                        hue="loss_pct", palette="cool", size="jitter_ms",
                        sizes=(30, 180), alpha=0.6, ax=ax)
        # línea de tendencia
        if len(sub) > 2:
            z = np.polyfit(sub["latency_cfg"], sub["overhead_ratio"], 1)
            p = np.poly1d(z)
            xs = sorted(sub["latency_cfg"].unique())
            ax.plot(xs, p(xs), "--", color="gray", linewidth=1.5, label="Tendencia")
        ax.set_title(f"{ver} — Overhead Ratio", fontweight="bold")
        ax.set_xlabel("Latencia Configurada (ms)")
        ax.set_ylabel("Overhead Ratio (ctrl / útil)")
        ax.legend(title="Loss % / Jitter", fontsize=8)
    fig.suptitle("Overhead Ratio vs. Latencia", fontsize=14, fontweight="bold")
    fig.savefig(f"{PATH_PLOTS}/6_overhead_ratio_{timestamp}.png", bbox_inches="tight", dpi=150)
    plt.close("all")

    # ── 7. Violin: distribución de TTE por jitter y versión ──────────────────
    fig, ax = plt.subplots(figsize=(10, 5))
    sns.violinplot(data=df, x="jitter_ms", y="tte_ms", hue="version",
                   split=True, palette=palette_v, inner="quartile",
                   density_norm="width", ax=ax)
    ax.set_title("Distribución de TTE por Jitter y Versión TLS", fontweight="bold")
    ax.set_xlabel("Jitter Configurado (ms)")
    ax.set_ylabel("TTE (ms)")
    fig.savefig(f"{PATH_PLOTS}/7_violin_tte_jitter_{timestamp}.png", bbox_inches="tight", dpi=150)
    plt.close("all")

    # ── 8. Dashboard de resumen: 4 métricas clave en una figura ──────────────
    fig = plt.figure(figsize=(16, 10))
    gs = gridspec.GridSpec(2, 2, figure=fig, hspace=0.45, wspace=0.35)

    # 8a – TTE medio por versión y latencia
    ax8a = fig.add_subplot(gs[0, 0])
    agg_tte = df.groupby(["latency_cfg", "version"])["tte_ms"].mean().reset_index()
    sns.lineplot(data=agg_tte, x="latency_cfg", y="tte_ms", hue="version",
                 palette=palette_v, marker="o", ax=ax8a)
    ax8a.set_title("TTE Promedio vs. Latencia", fontweight="bold")
    ax8a.set_xlabel("Latencia (ms)"); ax8a.set_ylabel("TTE (ms)")

    # 8b – Handshake Latency media por versión y certificado
    ax8b = fig.add_subplot(gs[0, 1])
    agg_hs = df.groupby(["cert_type", "version"])["handshake_ms"].mean().reset_index()
    sns.barplot(data=agg_hs, x="cert_type", y="handshake_ms", hue="version",
                palette=palette_v, ax=ax8b)
    ax8b.set_title("Handshake Latency por Certificado", fontweight="bold")
    ax8b.set_xlabel("Certificado"); ax8b.set_ylabel("Handshake (ms)")

    # 8c – Success Rate global por versión
    ax8c = fig.add_subplot(gs[1, 0])
    sr_ver = df.groupby("version")["success"].mean().mul(100).reset_index()
    bars = ax8c.bar(sr_ver["version"], sr_ver["success"],
                    color=[palette_v[v] for v in sr_ver["version"]], width=0.4)
    ax8c.set_ylim(0, 110)
    for bar in bars:
        ax8c.text(bar.get_x() + bar.get_width()/2, bar.get_height() + 1,
                  f"{bar.get_height():.1f}%", ha="center", fontsize=11)
    ax8c.set_title("Success Rate Global", fontweight="bold")
    ax8c.set_ylabel("Tasa de Éxito (%)")

    # 8d – Overhead Ratio medio por versión y certificado
    ax8d = fig.add_subplot(gs[1, 1])
    agg_or = df.groupby(["cert_type", "version"])["overhead_ratio"].mean().reset_index()
    sns.barplot(data=agg_or, x="cert_type", y="overhead_ratio", hue="version",
                palette=palette_v, ax=ax8d)
    ax8d.set_title("Overhead Ratio por Certificado", fontweight="bold")
    ax8d.set_xlabel("Certificado"); ax8d.set_ylabel("Ratio (ctrl/útil)")

    fig.suptitle("Dashboard de Resumen — Experimento TLS", fontsize=16, fontweight="bold")
    fig.savefig(f"{PATH_PLOTS}/8_dashboard_{timestamp}.png", bbox_inches="tight", dpi=150)
    plt.close("all")

    print(f"✓ 8 gráficas guardadas en '{PATH_PLOTS}/'")


# ─── Pipeline principal ───────────────────────────────────────────────────────

def run():
    manager = ExperimentManager(interface="lo")

    latencias    = [20, 100, 300]
    perdidas     = [0, 1, 5]
    jitters      = [0, 10, 50]
    versiones    = ["TLS1.2", "TLS1.3"]
    certificados = ["short", "long"]
    repeticiones = 30   # mínimo 30 para distribución normal

    ts = datetime.now().strftime("%Y%m%d_%H%M%S")

    try:
        for l in latencias:
            for p in perdidas:
                for j in jitters:
                    manager.set_network(l, p, j)

                    for v in versiones:
                        for c in certificados:
                            for i in range(repeticiones):
                                srv = manager.start_openssl_server(v, c)
                                time.sleep(0.1)

                                metrics = manager.measure_connection(v)

                                srv.terminate()
                                srv.wait()

                                manager.results.append({
                                    # Parámetros del experimento
                                    "version":    v,
                                    "latency_cfg": l,
                                    "loss_pct":   p,
                                    "jitter_ms":  j,
                                    "cert_type":  c,
                                    "iteration":  i,
                                    # ── Métricas ──────────────────────────
                                    "tte_ms":         metrics["tte_ms"],
                                    "handshake_ms":   metrics["handshake_ms"],
                                    "overhead_ratio": metrics["overhead_ratio"],
                                    "retrans_count":  metrics["retrans_count"],
                                    "success":        metrics["success"],
                                })

                    print(f"✓ Lat:{l}ms | Loss:{p}% | Jitter:{j}ms completado")

        # ── Persistencia ──────────────────────────────────────────────────────
        df_all = pd.DataFrame(manager.results)

        # CSV completo (incluyendo fallos para calcular success rate real)
        df_all.to_csv(f"{PATH_DATA}/metrics_raw_{ts}.csv", index=False)

        # CSV sin NaN para análisis de rendimiento (solo conexiones exitosas)
        df_clean = df_all.dropna(subset=["tte_ms", "handshake_ms"])
        df_clean.to_csv(f"{PATH_DATA}/metrics_clean_{ts}.csv", index=False)

        print(f"✓ CSVs guardados en '{PATH_DATA}/'")
        print(f"  · metrics_raw_{ts}.csv   — todos los intentos ({len(df_all)} filas)")
        print(f"  · metrics_clean_{ts}.csv — solo exitosos ({len(df_clean)} filas)")

        # ── Gráficas ──────────────────────────────────────────────────────────
        generate_plots(df_clean, ts)

    finally:
        manager.clear_network()
        manager.ip.close()


if __name__ == "__main__":
    if os.geteuid() != 0:
        print("Error: Ejecuta con sudo.")
    else:
        run()