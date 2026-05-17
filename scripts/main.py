import pandas as pd
import numpy as np
import time
import subprocess
import os
import matplotlib.pyplot as plt
import seaborn as sns
from pyroute2 import IPRoute
from datetime import datetime

# Rutas
PATH_DATA = "data"
PATH_PLOTS = "plots"
PATH_LOGS = "logs"

for folder in [PATH_DATA, PATH_PLOTS, PATH_LOGS]:
    os.makedirs(folder, exist_ok=True)

class ExperimentManager:
    def __init__(self, interface="lo"):
        self.ip = IPRoute()
        try:
            self.interface = self.ip.link_lookup(ifname=interface)[0]
        except Exception as e:
            print(f"Error: Interfaz {interface} no encontrada: {e}")
            exit(1)
        self.results = []

    def set_network_gilbert_elliot(self, latency, p_gb, p_bg, jitter=0):
        """Configura la red usando el modelo de ráfagas de Gilbert-Elliot."""
        self.clear_network()
        latency_usec = int(latency) * 1000
        jitter_usec = int(jitter) * 1000
        
        # gemodel "ge" activa Gilbert-Elliot en el kernel.
        # r=0 (0% pérdida en estado Good), h=100 (100% pérdida en estado Bad).
        self.ip.tc("add", "netem", self.interface, 
                   handle="1:",
                   delay=latency_usec, 
                   jitter=jitter_usec, 
                   distribution="normal",
                   gemodel="ge",
                   p=float(p_gb),
                   q=float(p_bg),
                   r=0.0,
                   h=100.0)

    def clear_network(self):
        try:
            self.ip.tc("del", "netem", self.interface, handle="1:")
        except:
            pass

    def start_openssl_server(self, version, cert_type, port=4433):
        cert_file = f"certs/cert_{cert_type}.pem"
        key_file = f"certs/key_{cert_type}.pem"
        tls_flag = "-tls1_2" if version == "TLS1.2" else "-tls1_3"
        
        cmd = ["openssl", "s_server", "-accept", str(port), "-cert", cert_file, "-key", key_file, tls_flag, "-www", "-quiet"]
        return subprocess.Popen(cmd, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)

    def measure_connection(self, version, port=4433):
        tls_flag = "-tls1_2" if version == "TLS1.2" else "-tls1_3"
        # Para que el s_server -www responda un payload y no cierre de inmediato,
        # enviamos una petición simulada con echo
        cmd = f"echo -e 'GET / HTTP/1.0\\r\\n\\r\\n' | timeout 5s openssl s_client -connect localhost:{port} {tls_flag} -brief"
        
        start_t = time.perf_counter()
        proc = subprocess.run(cmd, shell=True, capture_output=True, text=True)
        end_t = time.perf_counter()
        
        return (end_t - start_t) * 1000 if proc.returncode == 0 else np.nan

# Generar gráficas
def generate_plots(df, timestamp):
    sns.set_theme(style="whitegrid")
    
    # Gráfica 1: Comparativa agrupada por los escenarios de ráfagas
    plt.figure(figsize=(12, 6))
    g = sns.catplot(
        data=df, kind="bar",
        x="latency_cfg", y="tte_ms", hue="version",
        col="loss_scenario", palette="magma", alpha=.8, height=5
    )
    g.set_axis_labels("Latencia Configurada (ms)", "Tiempo de Conexión (ms)")
    g.set_titles("Escenario de Pérdida: {col_name}")
    plt.savefig(f"{PATH_PLOTS}/comparativa_tls_ge_{timestamp}.png", bbox_inches="tight")
    plt.close('all')
    
    # Gráfica 2: Impacto del certificado
    plt.figure(figsize=(10, 6))
    sns.boxplot(data=df, x="cert_type", y="tte_ms", hue="version", palette="viridis")
    plt.title("Impacto del Tamaño del Certificado en el Handshake (Gilbert-Elliot)")
    plt.savefig(f"{PATH_PLOTS}/impacto_cert_ge_{timestamp}.png", bbox_inches="tight")
    plt.close('all')
    print(f"Gráficas guardadas en {PATH_PLOTS}/")

# Pipeline principal
def run():
    manager = ExperimentManager(interface="lo")
    latencias = [20, 100, 300]
    jitters = [0, 10, 50]
    versiones = ["TLS1.2", "TLS1.3"]
    certificados = ["short", "long"]
    repeticiones = 30 

    # Definición de escenarios de ráfagas basados en Gilbert-Elliot
    # p_gb: prob. de caer en ráfaga de pérdida | p_bg: prob. de salir de la ráfaga
    escenarios_perdida = [
        {"name": "No_Loss",       "p_gb": 0.0,  "p_bg": 100.0},
        {"name": "Short_Bursts",  "p_gb": 2.0,  "p_bg": 50.0},  # Cae poco, sale rápido (ráfagas cortas)
        {"name": "Long_Bursts",   "p_gb": 5.0,  "p_bg": 15.0}   # Cae más, le cuesta salir (ráfagas largas persistentes)
    ]

    ts = datetime.now().strftime("%Y%m%d_%H%M%S")
    
    try:
        for l in latencias:
            for esc in escenarios_perdida:
                for v in versiones:
                    for c in certificados:
                        for j in jitters:
                            # Aplicar parámetros del escenario de ráfagas
                            manager.set_network_gilbert_elliot(l, esc["p_gb"], esc["p_bg"], j)
                            
                            for i in range(repeticiones):
                                srv = manager.start_openssl_server(v, c)
                                time.sleep(0.1)
                                tte = manager.measure_connection(v)
                                srv.terminate()
                                srv.wait() # Asegura que se cierre el proceso antes de la siguiente iteración
                                
                                manager.results.append({
                                    'version': v, 
                                    'latency_cfg': l, 
                                    'loss_scenario': esc["name"],
                                    'p_gb': esc["p_gb"],
                                    'p_bg': esc["p_bg"],
                                    'jitter_ms': j,
                                    'cert_type': c, 
                                    'tte_ms': tte
                                })
                            print(f"Hecho: {v} | Lat: {l}ms | Escenario: {esc['name']} | Jitter: {j} | Cert: {c}")

        # Guardar datos (Quitamos NaN para que no rompa el análisis estadístico de rendimiento)
        df = pd.DataFrame(manager.results).dropna()
        df.to_csv(f"{PATH_DATA}/metrics_ge_{ts}.csv", index=False)
        print(f"CSV guardado en {PATH_DATA}/")
        generate_plots(df, ts)

    finally:
        manager.clear_network()

if __name__ == "__main__":
    if os.geteuid() != 0:
        print("Error: Ejecuta con sudo.")
    else:
        run()