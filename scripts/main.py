import os
import re
import time
import warnings
import subprocess
from datetime import datetime

import numpy as np
import pandas as pd

import matplotlib.pyplot as plt
import matplotlib.gridspec as gridspec
import seaborn as sns

from pyroute2 import IPRoute

import scipy.stats as stats
import statsmodels.api as sm
from statsmodels.formula.api import ols, logit
from statsmodels.stats.multicomp import pairwise_tukeyhsd

warnings.filterwarnings("ignore")

PATH_DATA = "data"
PATH_PLOTS = "plots"
PATH_LOGS = "logs"

for folder in [PATH_DATA, PATH_PLOTS, PATH_LOGS]:
    os.makedirs(folder, exist_ok=True)


def _get_tcp_retransmits() -> int:
    """Obtiene el acumulado global de retransmisiones TCP desde el kernel Linux."""
    try:
        with open("/proc/net/netstat") as f:
            lines = f.read().splitlines()
        for i, line in enumerate(lines):
            if line.startswith("TcpExt:") and i + 1 < len(lines):
                keys = line.split()
                values = lines[i + 1].split()
                if "RetransSegs" in keys:
                    return int(values[keys.index("RetransSegs")])
                if "TCPRetransFail" in keys:
                    return int(values[keys.index("TCPRetransFail")])
    except Exception:
        pass
    return 0


def _parse_openssl_output(stderr: str, stdout: str):
    """
    Extrae del output extendido de openssl s_client los bytes de control y datos.
    Removido el sesgo de -brief para garantizar la lectura de estadísticas.
    """
    ctrl_bytes = 0
    data_bytes = 0

    hs_match = re.search(
        r"handshake\s+has\s+read\s+(\d+)\s+bytes\s+and\s+written\s+(\d+)\s+bytes",
        stderr,
        re.I,
    )
    if hs_match:
        ctrl_bytes = int(hs_match.group(1)) + int(hs_match.group(2))

    cl_match = re.search(r"Content-Length:\s*(\d+)", stdout, re.I)
    if cl_match:
        data_bytes = int(cl_match.group(1))
    elif stdout:
        data_bytes = len(stdout.encode("utf-8", errors="ignore"))

    return ctrl_bytes, max(data_bytes, 1)


def cohens_d(x, y):
    """Calcula el tamaño del efecto usando Cohen's d."""
    nx, ny = len(x), len(y)
    dof = nx + ny - 2
    pooled_std = np.sqrt(
        ((nx - 1) * np.var(x, ddof=1) + (ny - 1) * np.var(y, ddof=1)) / dof
    )
    return (np.mean(x) - np.mean(y)) / pooled_std


def bootstrap_ci(data, n_boot=2000, ci=95):
    """Calcula el intervalo de confianza por remuestreo (Bootstrap) para la media."""
    means = []
    for _ in range(n_boot):
        sample = np.random.choice(data, size=len(data), replace=True)
        means.append(np.mean(sample))
    alpha = (100 - ci) / 2
    return np.percentile(means, alpha), np.percentile(means, 100 - alpha)


class ExperimentManager:
    def __init__(self, interface="lo"):
        self.ip = IPRoute()
        try:
            self.interface = self.ip.link_lookup(ifname=interface)[0]
        except Exception as e:
            print(f"Error: interfaz no encontrada -> {e}")
            exit(1)
        self.results = []

    def clear_network(self):
        try:
            self.ip.tc("del", "netem", self.interface, handle="1:")
        except Exception:
            pass

    def set_network_gilbert_elliot(self, latency, p_gb, p_bg, jitter=0):
        self.clear_network()
        self.ip.tc(
            "add", "netem", self.interface, handle="1:",
            delay=int(latency) * 1000,
            jitter=int(jitter) * 1000,
            distribution="normal",
            gemodel="ge",
            p=float(p_gb),
            q=float(p_bg),
            r=0.0,
            h=100.0,
        )

    def start_openssl_server(self, version, cert_type, port):
        cert_file = f"certs/cert_{cert_type}.pem"
        key_file = f"certs/key_{cert_type}.pem"
        tls_flag = "-tls1_2" if version == "TLS1.2" else "-tls1_3"
        
        cmd = [
            "openssl", "s_server", "-accept", str(port),
            "-cert", cert_file, "-key", key_file,
            tls_flag, "-www", "-quiet"
        ]
        return subprocess.Popen(cmd, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)

    def measure_connection(self, version, port):
        tls_flag = "-tls1_2" if version == "TLS1.2" else "-tls1_3"
        retrans_before = _get_tcp_retransmits()

        # Medición TTE completo (Sin -brief para capturar bytes detallados en stderr)
        cmd_full = (
            f"echo -e 'GET / HTTP/1.0\\r\\n\\r\\n' | "
            f"timeout 5s openssl s_client -connect localhost:{port} {tls_flag}"
        )
        t0 = time.perf_counter()
        proc_full = subprocess.run(cmd_full, shell=True, capture_output=True, text=True)
        tte_ms = (time.perf_counter() - t0) * 1000
        success = 1 if proc_full.returncode == 0 else 0
        if not success:
            tte_ms = np.nan

        # Medición Latencia del Handshake Aislado
        cmd_hs = (
            f"timeout 5s openssl s_client -connect localhost:{port} "
            f"{tls_flag} -no_ticket -sess_out /dev/null < /dev/null"
        )
        t1 = time.perf_counter()
        proc_hs = subprocess.run(cmd_hs, shell=True, capture_output=True, text=True)
        handshake_ms = (time.perf_counter() - t1) * 1000 if proc_hs.returncode == 0 else np.nan

        # Parsear métricas criptográficas
        ctrl_bytes, data_bytes = _parse_openssl_output(proc_full.stderr, proc_full.stdout)
        overhead_ratio = (
            ctrl_bytes / data_bytes
            if success and ctrl_bytes > 0 and data_bytes > 0
            else np.nan
        )

        retrans_after = _get_tcp_retransmits()
        retrans_count = max(retrans_after - retrans_before, 0)

        return {
            "tte_ms": tte_ms,
            "handshake_ms": handshake_ms,
            "overhead_ratio": overhead_ratio,
            "retrans_count": retrans_count,
            "success": success,
        }


def execute_statistical_analysis(df_all, df_clean, timestamp):
    report = []
    report.append("=" * 80)
    report.append(f"REPORTE ESTADÍSTICO FORMAL — VERSIÓN OPTIMIZADA ({timestamp})")
    report.append("=" * 80)
    report.append("")

    # 1. Welch T-Test bajo Estrés Crítico
    report.append("1. WELCH T-TEST (300ms Latencia, 50ms Jitter, Long_Bursts)")
    report.append("-" * 80)
    sub = df_clean[(df_clean.latency_cfg == 300) & (df_clean.jitter_ms == 50) & (df_clean.loss_scenario == "Long_Bursts")]
    tls12 = sub[sub.version == "TLS1.2"]["tte_ms"].dropna()
    tls13 = sub[sub.version == "TLS1.3"]["tte_ms"].dropna()

    if len(tls12) > 3 and len(tls13) > 3:
        t_stat, p_val = stats.ttest_ind(tls12, tls13, equal_var=False)
        d = cohens_d(tls12, tls13)
        ci12 = bootstrap_ci(tls12)
        ci13 = bootstrap_ci(tls13)

        report.append(f"TLS1.2 mean: {tls12.mean():.2f} ms | TLS1.3 mean: {tls13.mean():.2f} ms")
        report.append(f"Welch t-statistic: {t_stat:.4f} | p-value: {p_val:.6e} | Cohen's d: {d:.4f}")
        report.append(f"TLS1.2 bootstrap CI95: [{ci12[0]:.2f}, {ci12[1]:.2f}]")
        report.append(f"TLS1.3 bootstrap CI95: [{ci13[0]:.2f}, {ci13[1]:.2f}]")
        report.append("Resultado: Diferencia estadísticamente " + ("significativa." if p_val < 0.05 else "no significativa."))
    else:
        report.append("Muestras insuficientes en condiciones críticas.")
    report.append("\n")

    # 2. Two-Way ANOVA
    report.append("2. TWO-WAY ANOVA (Interacción global)")
    report.append("-" * 80)
    model = ols("tte_ms ~ C(version) * C(loss_scenario)", data=df_clean).fit()
    anova = sm.stats.anova_lm(model, typ=2)
    report.append(anova.to_string())
    report.append("\n")

    # 3. Tukey HSD
    report.append("3. PRUEBA POST-HOC TUKEY HSD")
    report.append("-" * 80)
    df_clean_cp = df_clean.copy()
    df_clean_cp["interaction_group"] = df_clean_cp["version"] + "_" + df_clean_cp["loss_scenario"]
    tukey = pairwise_tukeyhsd(endog=df_clean_cp["tte_ms"], groups=df_clean_cp["interaction_group"], alpha=0.05)
    report.append(str(tukey.summary()))
    report.append("\n")

    # 4. Regresión Logística para Success Rate
    report.append("4. REGRESIÓN LOGÍSTICA (Modelado del Éxito de Conexión)")
    report.append("-" * 80)
    try:
        logit_model = logit(
            "success ~ C(version, Treatment('TLS1.2')) + latency_cfg + I(latency_cfg**2) + jitter_ms + C(loss_scenario, Treatment('No_Loss'))",
            data=df_all
        ).fit(disp=0)
        report.append(logit_model.summary().as_text())
        report.append("\nOdds Ratios:")
        odds_ratios = np.exp(logit_model.params)
        for idx, value in odds_ratios.items():
            if idx != "Intercept":
                report.append(f"  · {idx}: {value:.4f}")
        report.append(f"\nPseudo R² (McFadden): {logit_model.prsquared:.4f}")
    except Exception as e:
        report.append(f"Error o separación completa en modelo logístico: {e}")

    report.append("\n" + "=" * 80)
    final_report = "\n".join(report)
    print(final_report)
    
    with open(f"{PATH_LOGS}/statistical_report_{timestamp}.txt", "w", encoding="utf-8") as f:
        f.write(final_report)


def generate_dashboard(df, timestamp):
    sns.set_theme(style="whitegrid", font_scale=1.05)
    palette_v = {"TLS1.2": "#E07B39", "TLS1.3": "#3A86FF"}

    # 1. Generación de las 2 Gráficas Individuales Requeridas
    # Gráfica de Barras por Latencia y Escenario
    g = sns.catplot(
        data=df, kind="bar", x="latency_cfg", y="tte_ms", hue="version",
        col="loss_scenario", palette=palette_v, errorbar=("ci", 95), capsize=0.1, height=4, aspect=1.1
    )
    g.set_axis_labels("Latencia (ms)", "TTE (ms)")
    g.fig.suptitle("TTE bajo Modelo Gilbert-Elliot", y=1.05, fontweight="bold")
    g.savefig(f"{PATH_PLOTS}/comparativa_tls_ge_{timestamp}.png", dpi=150, bbox_inches="tight")
    plt.close("all")

    # Boxplot del impacto de certificados
    fig, ax = plt.subplots(figsize=(9, 5))
    sns.boxplot(data=df, x="cert_type", y="tte_ms", hue="version", palette=palette_v, ax=ax)
    ax.set_title("Impacto del Tamaño del Certificado en el Handshake (Gilbert-Elliot)", fontweight="bold")
    fig.savefig(f"{PATH_PLOTS}/impacto_cert_ge_{timestamp}.png", dpi=150, bbox_inches="tight")
    plt.close("all")

    # 2. Construcción del Dashboard Unificado de Resumen
    fig = plt.figure(figsize=(16, 10))
    gs = gridspec.GridSpec(2, 2, figure=fig, hspace=0.45, wspace=0.35)

    # 8a - Evolución del TTE medio
    ax8a = fig.add_subplot(gs[0, 0])
    agg_tte = df.groupby(["latency_cfg", "version"])["tte_ms"].mean().reset_index()
    sns.lineplot(data=agg_tte, x="latency_cfg", y="tte_ms", hue="version", palette=palette_v, marker="o", ax=ax8a)
    ax8a.set_title("TTE Promedio vs. Latencia", fontweight="bold")

    # 8b - Latencia neta del Handshake aislado
    ax8b = fig.add_subplot(gs[0, 1])
    agg_hs = df.groupby(["cert_type", "version"])["handshake_ms"].mean().reset_index()
    sns.barplot(data=agg_hs, x="cert_type", y="handshake_ms", hue="version", palette=palette_v, ax=ax8b)
    ax8b.set_title("Handshake Latency por Certificado", fontweight="bold")

    # 8c - Distribución Global libre de avisos de deprecación
    ax8c = fig.add_subplot(gs[1, 0])
    sns.boxplot(data=df, x="version", y="tte_ms", hue="version", palette=palette_v, ax=ax8c, legend=False)
    ax8c.set_title("Distribución Global del TTE", fontweight="bold")

    # 8d - Overhead Ratio Corregido (¡Ahora sí poblado!)
    ax8d = fig.add_subplot(gs[1, 1])
    agg_or = df.groupby(["cert_type", "version"])["overhead_ratio"].mean().reset_index()
    sns.barplot(data=agg_or, x="cert_type", y="overhead_ratio", hue="version", palette=palette_v, ax=ax8d)
    ax8d.set_title("Overhead Ratio por Certificado", fontweight="bold")
    ax8d.set_ylabel("Ratio (ctrl/útil)")

    fig.suptitle("Dashboard de Resumen — Modelo Gilbert-Elliot en TLS", fontsize=16, fontweight="bold")
    fig.savefig(f"{PATH_PLOTS}/dashboard_resumen_{timestamp}.png", dpi=150, bbox_inches="tight")
    plt.close("all")
    print(f"✓ Gráficas individuales y Dashboard avanzado guardados en '{PATH_PLOTS}/'")

def run():
    manager = ExperimentManager(interface="lo")

    latencias = [20, 100, 300]
    jitters = [0, 10, 50]
    versiones = ["TLS1.2", "TLS1.3"]
    certificados = ["short", "long"]
    repeticiones = 30 

    escenarios_perdida = [
        {"name": "No_Loss",       "p_gb": 0.0,  "p_bg": 100.0},
        {"name": "Short_Bursts",  "p_gb": 2.0,  "p_bg": 50.0},
        {"name": "Long_Bursts",   "p_gb": 5.0,  "p_bg": 15.0}
    ]

    timestamp = datetime.now().strftime("%Y%m%d_%H%M%S")
    
    # Mapeo estratégico de puertos para habilitar la arquitectura persistente de v4
    port_map = {"TLS1.2": 4433, "TLS1.3": 4434}
    servers = []

    try:
        # Inicialización de Servidores Persistentes (Remueve el spawn overhead del bucle interno)
        for version in versiones:
            for cert in certificados:
                port = port_map[version] + (0 if cert == "short" else 10)
                srv = manager.start_openssl_server(version, cert, port)
                servers.append(srv)
        time.sleep(1.5)

        # Ejecución de la Matriz Experimental de Gilbert-Elliot
        for latency in latencias:
            for scenario in escenarios_perdida:
                for jitter in jitters:
                    manager.set_network_gilbert_elliot(latency, scenario["p_gb"], scenario["p_bg"], jitter)

                    for version in versiones:
                        for cert in certificados:
                            port = port_map[version] + (0 if cert == "short" else 10)
                            
                            for i in range(repeticiones):
                                metrics = manager.measure_connection(version, port)

                                manager.results.append({
                                    "version": version,
                                    "latency_cfg": latency,
                                    "loss_scenario": scenario["name"],
                                    "p_gb": scenario["p_gb"],
                                    "p_bg": scenario["p_bg"],
                                    "jitter_ms": jitter,
                                    "cert_type": cert,
                                    "iteration": i,
                                    "tte_ms": metrics["tte_ms"],
                                    "handshake_ms": metrics["handshake_ms"],
                                    "overhead_ratio": metrics["overhead_ratio"],
                                    "retrans_count": metrics["retrans_count"],
                                    "success": metrics["success"],
                                })

                    print(f"✓ Versión: {version} | Latencia: {latency}ms | Escenario: {scenario['name']} | Jitter: {jitter} completado")

        # Persistencia del Dataset
        df_all = pd.DataFrame(manager.results)
        df_clean = df_all.dropna(subset=["tte_ms", "handshake_ms"])

        df_all.to_csv(f"{PATH_DATA}/metrics_raw_{timestamp}.csv", index=False)
        df_clean.to_csv(f"{PATH_DATA}/metrics_clean_{timestamp}.csv", index=False)
        print("✓ Datasets CSV exportados con éxito.")

        # Generar salidas gráficas y ejecutar motor matemático inferencial
        generate_dashboard(df_clean, timestamp)
        execute_statistical_analysis(df_all, df_clean, timestamp)

    finally:
        manager.clear_network()
        for srv in servers:
            try:
                srv.terminate()
                srv.wait()
            except Exception:
                pass


if __name__ == "__main__":
    if os.geteuid() != 0:
        print("Error: Ejecuta con sudo.")
    else:
        run()