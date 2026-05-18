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

# ─────────────────────────────────────────────────────────────
# Estadística
# ─────────────────────────────────────────────────────────────

import scipy.stats as stats
import statsmodels.api as sm

from statsmodels.formula.api import ols, logit
from statsmodels.stats.multicomp import pairwise_tukeyhsd

warnings.filterwarnings("ignore")

# ─────────────────────────────────────────────────────────────
# Rutas
# ─────────────────────────────────────────────────────────────

PATH_DATA = "data"
PATH_PLOTS = "plots"
PATH_LOGS = "logs"

for folder in [PATH_DATA, PATH_PLOTS, PATH_LOGS]:
    os.makedirs(folder, exist_ok=True)


# ─────────────────────────────────────────────────────────────
# Helpers de red
# ─────────────────────────────────────────────────────────────


def _get_tcp_retransmits() -> int:
    """Obtiene retransmisiones TCP acumuladas desde el kernel Linux."""

    try:
        with open("/proc/net/netstat") as f:
            lines = f.read().splitlines()

        for i, line in enumerate(lines):
            if line.startswith("TcpExt:") and i + 1 < len(lines):
                keys = line.split()
                values = lines[i + 1].split()

                if "RetransSegs" in keys:
                    idx = keys.index("RetransSegs")
                    return int(values[idx])

                if "TCPRetransFail" in keys:
                    idx = keys.index("TCPRetransFail")
                    return int(values[idx])

    except Exception:
        pass

    return 0



def _parse_openssl_output(stderr: str, stdout: str):
    """Extrae bytes de handshake y payload HTTP."""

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


# ─────────────────────────────────────────────────────────────
# Effect Size
# ─────────────────────────────────────────────────────────────


def cohens_d(x, y):
    """Calcula Cohen's d."""

    nx = len(x)
    ny = len(y)

    dof = nx + ny - 2

    pooled_std = np.sqrt(
        ((nx - 1) * np.var(x, ddof=1) + (ny - 1) * np.var(y, ddof=1)) / dof
    )

    return (np.mean(x) - np.mean(y)) / pooled_std


# ─────────────────────────────────────────────────────────────
# Bootstrap Confidence Interval
# ─────────────────────────────────────────────────────────────


def bootstrap_ci(data, n_boot=2000, ci=95):
    """Bootstrap confidence interval para la media."""

    means = []

    for _ in range(n_boot):
        sample = np.random.choice(data, size=len(data), replace=True)
        means.append(np.mean(sample))

    alpha = (100 - ci) / 2

    lower = np.percentile(means, alpha)
    upper = np.percentile(means, 100 - alpha)

    return lower, upper


# ─────────────────────────────────────────────────────────────
# Clase experimental
# ─────────────────────────────────────────────────────────────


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
            "add",
            "netem",
            self.interface,
            handle="1:",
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
            "openssl",
            "s_server",
            "-accept",
            str(port),
            "-cert",
            cert_file,
            "-key",
            key_file,
            tls_flag,
            "-www",
            "-quiet",
        ]

        return subprocess.Popen(
            cmd,
            stdout=subprocess.DEVNULL,
            stderr=subprocess.DEVNULL,
        )

    def measure_connection(self, version, port):

        tls_flag = "-tls1_2" if version == "TLS1.2" else "-tls1_3"

        retrans_before = _get_tcp_retransmits()

        cmd_full = (
            f"echo -e 'GET / HTTP/1.0\\r\\n\\r\\n' | "
            f"timeout 5s openssl s_client -connect localhost:{port} {tls_flag}"
        )

        t0 = time.perf_counter()

        proc_full = subprocess.run(
            cmd_full,
            shell=True,
            capture_output=True,
            text=True,
        )

        tte_ms = (time.perf_counter() - t0) * 1000

        success = 1 if proc_full.returncode == 0 else 0

        if not success:
            tte_ms = np.nan

        cmd_hs = (
            f"timeout 5s openssl s_client -connect localhost:{port} "
            f"{tls_flag} -no_ticket -sess_out /dev/null < /dev/null"
        )

        t1 = time.perf_counter()

        proc_hs = subprocess.run(
            cmd_hs,
            shell=True,
            capture_output=True,
            text=True,
        )

        handshake_ms = (
            (time.perf_counter() - t1) * 1000
            if proc_hs.returncode == 0
            else np.nan
        )

        ctrl_bytes, data_bytes = _parse_openssl_output(
            proc_full.stderr,
            proc_full.stdout,
        )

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


# ─────────────────────────────────────────────────────────────
# Estadística Formal
# ─────────────────────────────────────────────────────────────


def execute_statistical_analysis(df_all, df_clean, timestamp):

    report = []

    report.append("=" * 80)
    report.append("REPORTE ESTADÍSTICO FORMAL")
    report.append("=" * 80)
    report.append("")

    # ─────────────────────────────────────────
    # Welch T-Test
    # ─────────────────────────────────────────

    report.append("1. WELCH T-TEST")
    report.append("-" * 80)

    sub = df_clean[
        (df_clean.latency_cfg == 300)
        & (df_clean.jitter_ms == 50)
        & (df_clean.loss_scenario == "Long_Bursts")
    ]

    tls12 = sub[sub.version == "TLS1.2"]["tte_ms"].dropna()
    tls13 = sub[sub.version == "TLS1.3"]["tte_ms"].dropna()

    if len(tls12) > 3 and len(tls13) > 3:

        t_stat, p_val = stats.ttest_ind(
            tls12,
            tls13,
            equal_var=False,
        )

        d = cohens_d(tls12, tls13)

        ci12 = bootstrap_ci(tls12)
        ci13 = bootstrap_ci(tls13)

        report.append(f"TLS1.2 mean: {tls12.mean():.2f} ms")
        report.append(f"TLS1.3 mean: {tls13.mean():.2f} ms")
        report.append("")

        report.append(f"Welch t-statistic: {t_stat:.4f}")
        report.append(f"p-value: {p_val:.6e}")
        report.append(f"Cohen's d: {d:.4f}")

        report.append("")

        report.append(
            f"TLS1.2 bootstrap CI95: [{ci12[0]:.2f}, {ci12[1]:.2f}]"
        )

        report.append(
            f"TLS1.3 bootstrap CI95: [{ci13[0]:.2f}, {ci13[1]:.2f}]"
        )

        report.append("")

        if p_val < 0.05:
            report.append("Resultado: diferencia estadísticamente significativa.")
        else:
            report.append("Resultado: no se detectó diferencia significativa.")

    report.append("\n")

    # ─────────────────────────────────────────
    # Two-Way ANOVA
    # ─────────────────────────────────────────

    report.append("2. TWO-WAY ANOVA")
    report.append("-" * 80)

    model = ols(
        "tte_ms ~ C(version) * C(loss_scenario)",
        data=df_clean,
    ).fit()

    anova = sm.stats.anova_lm(model, typ=2)

    report.append(anova.to_string())
    report.append("\n")

    # ─────────────────────────────────────────
    # Tukey HSD
    # ─────────────────────────────────────────

    report.append("3. TUKEY HSD")
    report.append("-" * 80)

    df_clean = df_clean.copy()

    df_clean["interaction_group"] = (
        df_clean["version"] + "_" + df_clean["loss_scenario"]
    )

    tukey = pairwise_tukeyhsd(
        endog=df_clean["tte_ms"],
        groups=df_clean["interaction_group"],
        alpha=0.05,
    )

    report.append(str(tukey.summary()))
    report.append("\n")

    # ─────────────────────────────────────────
    # Logistic Regression
    # ─────────────────────────────────────────

    report.append("4. REGRESIÓN LOGÍSTICA")
    report.append("-" * 80)

    try:

        logit_model = logit(
            "success ~ C(version, Treatment('TLS1.2')) + latency_cfg + I(latency_cfg**2) + jitter_ms + C(loss_scenario, Treatment('No_Loss'))",
            data=df_all,
        ).fit(disp=0)

        report.append(logit_model.summary().as_text())
        report.append("\n")

        odds_ratios = np.exp(logit_model.params)

        report.append("Odds Ratios:")

        for idx, value in odds_ratios.items():
            if idx != "Intercept":
                report.append(f"{idx}: {value:.4f}")

        report.append("\n")
        report.append(f"Pseudo R² (McFadden): {logit_model.prsquared:.4f}")

    except Exception as e:
        report.append(f"Error en modelo logístico: {e}")

    report.append("\n")
    report.append("=" * 80)

    final_report = "\n".join(report)

    print(final_report)

    with open(
        f"{PATH_LOGS}/statistical_report_{timestamp}.txt",
        "w",
        encoding="utf-8",
    ) as f:
        f.write(final_report)


# ─────────────────────────────────────────────────────────────
# Visualización
# ─────────────────────────────────────────────────────────────


def generate_plots(df, timestamp):

    sns.set_theme(style="whitegrid", font_scale=1.05)

    palette = {
        "TLS1.2": "#E07B39",
        "TLS1.3": "#3A86FF",
    }

    # TTE

    g = sns.catplot(
        data=df,
        kind="bar",
        x="latency_cfg",
        y="tte_ms",
        hue="version",
        col="loss_scenario",
        palette=palette,
        errorbar=("ci", 95),
        capsize=0.1,
        height=4,
        aspect=1.1,
    )

    g.set_axis_labels("Latencia (ms)", "TTE (ms)")

    g.fig.suptitle(
        "TTE bajo Modelo Gilbert-Elliot",
        y=1.02,
        fontweight="bold",
    )

    g.savefig(
        f"{PATH_PLOTS}/tte_comparison_{timestamp}.png",
        dpi=150,
        bbox_inches="tight",
    )

    plt.close("all")

    # Violin

    fig, ax = plt.subplots(figsize=(10, 5))

    sns.violinplot(
        data=df,
        x="jitter_ms",
        y="tte_ms",
        hue="version",
        split=True,
        inner="quartile",
        palette=palette,
        density_norm="width",
        ax=ax,
    )

    ax.set_title("Distribución TTE vs Jitter", fontweight="bold")

    fig.savefig(
        f"{PATH_PLOTS}/violin_tte_{timestamp}.png",
        dpi=150,
        bbox_inches="tight",
    )

    plt.close("all")


# ─────────────────────────────────────────────────────────────
# Pipeline principal
# ─────────────────────────────────────────────────────────────


def run():

    manager = ExperimentManager(interface="lo")

    latencias = [20, 100, 300]
    jitters = [0, 10, 50]

    versiones = ["TLS1.2", "TLS1.3"]
    certificados = ["short", "long"]

    repeticiones = 30

    escenarios_perdida = [
        {
            "name": "No_Loss",
            "p_gb": 0.0,
            "p_bg": 100.0,
        },
        {
            "name": "Short_Bursts",
            "p_gb": 2.0,
            "p_bg": 50.0,
        },
        {
            "name": "Long_Bursts",
            "p_gb": 5.0,
            "p_bg": 15.0,
        },
    ]

    timestamp = datetime.now().strftime("%Y%m%d_%H%M%S")

    port_map = {
        "TLS1.2": 4433,
        "TLS1.3": 4434,
    }

    servers = []

    try:

        # ─────────────────────────────────────
        # Servidores persistentes
        # ─────────────────────────────────────

        for version in versiones:
            for cert in certificados:

                port = port_map[version] + (0 if cert == "short" else 10)

                srv = manager.start_openssl_server(
                    version,
                    cert,
                    port,
                )

                servers.append(srv)

        time.sleep(1.5)

        # ─────────────────────────────────────
        # Experimento
        # ─────────────────────────────────────

        for latency in latencias:

            for scenario in escenarios_perdida:

                for jitter in jitters:

                    manager.set_network_gilbert_elliot(
                        latency,
                        scenario["p_gb"],
                        scenario["p_bg"],
                        jitter,
                    )

                    for version in versiones:

                        for cert in certificados:

                            port = port_map[version] + (
                                0 if cert == "short" else 10
                            )

                            for i in range(repeticiones):

                                metrics = manager.measure_connection(
                                    version,
                                    port,
                                )

                                manager.results.append(
                                    {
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
                                        "overhead_ratio": metrics[
                                            "overhead_ratio"
                                        ],
                                        "retrans_count": metrics[
                                            "retrans_count"
                                        ],
                                        "success": metrics["success"],
                                    }
                                )

                    print(
                        f"✓ latency={latency}ms | scenario={scenario['name']} | jitter={jitter}"
                    )

        # ─────────────────────────────────────
        # DataFrames
        # ─────────────────────────────────────

        df_all = pd.DataFrame(manager.results)

        df_clean = df_all.dropna(
            subset=["tte_ms", "handshake_ms"]
        )

        df_all.to_csv(
            f"{PATH_DATA}/metrics_raw_{timestamp}.csv",
            index=False,
        )

        df_clean.to_csv(
            f"{PATH_DATA}/metrics_clean_{timestamp}.csv",
            index=False,
        )

        print("✓ CSVs exportados")

        # ─────────────────────────────────────
        # Visualización
        # ─────────────────────────────────────

        generate_plots(df_clean, timestamp)

        # ─────────────────────────────────────
        # Estadística
        # ─────────────────────────────────────

        execute_statistical_analysis(
            df_all,
            df_clean,
            timestamp,
        )

    finally:

        manager.clear_network()

        for srv in servers:
            try:
                srv.terminate()
            except Exception:
                pass


# ─────────────────────────────────────────────────────────────
# Main
# ─────────────────────────────────────────────────────────────


if __name__ == "__main__":

    if os.geteuid() != 0:
        print("Ejecuta con sudo.")
    else:
        run()
