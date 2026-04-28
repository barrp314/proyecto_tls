import pandas as pd
import numpy as np
import time
import subprocess
import os
import matplotlib.pyplot as plt
import seaborn as sns
from pyroute2 import IPRoute
from datetime import datetime

#rutas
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

    def set_network(self, latency, loss, jitter=0):
        self.clear_network()
        latency_usec = int(latency) * 1000
        jitter_usec = int(jitter) * 1000
        
        self.ip.tc("add", "netem", self.interface, 
                   handle="1:",
                   delay=latency_usec, 
                   jitter=jitter_usec, 
                   loss=int(loss),
                   distribution="normal")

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
        cmd = f"timeout 5s openssl s_client -connect localhost:{port} {tls_flag} -brief < /dev/null"
        
        start_t = time.perf_counter()
        proc = subprocess.run(cmd, shell=True, capture_output=True, text=True)
        end_t = time.perf_counter()
        
        return (end_t - start_t) * 1000 if proc.returncode == 0 else np.nan

#generar gráficas
def generate_plots(df, timestamp):
    sns.set_theme(style="whitegrid")
    
    #gráfica 1
    plt.figure(figsize=(12, 6))
    g = sns.catplot(
        data=df, kind="bar",
        x="latency_cfg", y="tte_ms", hue="version",
        col="loss_pct", palette="magma", alpha=.8, height=5
    )
    g.set_axis_labels("Latencia Configurada (ms)", "Tiempo de Conexión (ms)")
    g.set_titles("Pérdida de Paquetes: {col_name}%")
    plt.savefig(f"{PATH_PLOTS}/comparativa_tls_{timestamp}.png")
    
    #gráfica 2
    plt.figure(figsize=(10, 6))
    sns.boxplot(data=df, x="cert_type", y="tte_ms", hue="version", palette="viridis")
    plt.title("Impacto del Tamaño del Certificado en el Handshake")
    plt.savefig(f"{PATH_PLOTS}/impacto_cert_{timestamp}.png")
    print(f"Gráficas guardadas en {PATH_PLOTS}/")

#pipeline principal
def run():
    manager = ExperimentManager(interface="lo")
    latencias = [20, 100, 300]
    perdidas = [0, 1, 5]
    jitters = [0,10, 50]
    versiones = ["TLS1.2", "TLS1.3"]
    certificados = ["short", "long"]
    repeticiones = 30 #minimo 30 para distribucion normal

    ts = datetime.now().strftime("%Y%m%d_%H%M%S")
    
    try:
        for l in latencias:
            for p in perdidas:
                for v in versiones:
                    for c in certificados:
                        for j in jitters:
                            manager.set_network(l, p, j)
                            for i in range(repeticiones):
                                srv = manager.start_openssl_server(v, c)
                                time.sleep(0.1)
                                tte = manager.measure_connection(v)
                                srv.terminate()
                                
                                manager.results.append({
                                    'version': v, 'latency_cfg': l, 'loss_pct': p, 'jitter_ms': j,
                                    'cert_type': c, 'tte_ms': tte
                                })
                            print(f"Hecho: {v} | Lat: {l}ms | Loss: {p}% | Jitter: {j} | Cert: {c}")

        #guardar datos
        df = pd.DataFrame(manager.results).dropna()
        df.to_csv(f"{PATH_DATA}/metrics_{ts}.csv", index=False)
        print(f"CSV guardado en {PATH_DATA}/")
        generate_plots(df, ts)

    finally:
        manager.clear_network()

if __name__ == "__main__":
    if os.geteuid() != 0:
        print("Error: Ejecuta con sudo.")
    else:
        run()