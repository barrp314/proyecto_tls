# Guía de Uso del Proyecto TLS

Bienvenido a la guía oficial de usuario y mantenimiento para el entorno de simulación de rendimiento sobre TLS 1.2 y TLS 1.3 utilizando emulación de canales markovianos. 

---

## A. Guía de Navegación Básica

| Comando | Operación | Explicación |
| :--- | :--- | :--- |
| `pwd` | Print Working Directory | Muestra la ruta completa de la carpeta donde estás parado actualmente. |
| `ls -la` | List | Lista todos los archivos y carpetas (incluyendo los ocultos que empiezan con un punto, como `.git`). |
| `cd <carpeta>` | Change Directory | Te mueve dentro de la carpeta especificada. Ejemplo: `cd scripts`. |
| `cd ..` | Go Back | Te regresa una carpeta hacia arriba en el árbol de directorios. |
| `clear` | Limpiar pantalla | Limpia la terminal visualmente para trabajar con mayor comodidad. |

Nunca escribas las rutas completas a mano. Escribe las primeras letras de una carpeta o archivo y presiona la tecla Tabulador (Tab ⇥) para que la terminal lo complete automáticamente. 

---

## B. Gestión de Versiones y Ciclo de Vida con Git

El repositorio está segmentado en Branches (Ramas) para mantener aislado el código de producción del código experimental con el modelo de ráfagas.

### 1. Refrescar memoria y listar ramas

Para verificar en qué rama estás parado y cuáles tienes creadas localmente en tu máquina:

```bash
git branch
```
*La rama activa aparecerá iluminada en color verde y con un asterisco (`*`).*


### 2. Cambiar entre ramas existentes

Para alternar el contenido de tu archivo `main.py` entre los distintos enfoques metodológicos:

```bash
# Cambiar al enfoque compacto de Gilbert-Elliot
git checkout version-1.1

# Cambiar al enfoque avanzado con Dashboard analítico completo
git checkout version-2.1
```

### 3. Crear nuevas ramas desde tu posición actual

Si deseas iniciar una nueva variante de los experimentos a partir de la rama en la que estás:

```bash
git checkout -b nueva-variante-experimento
```
(La bandera `-b` le indica a Git que cree la rama y te mueva a ella inmediatamente).

### 4. Guardar tus avances de manera segura (Commit)

Cada vez que realices cambios en el código dentro de la carpeta `scripts`, debes registrar el progreso en el historial de Git para evitar pérdidas accidentales:

```bash
# 1. Asegúrate de estar parado en la ruta ~/proyecto_tls
# 2. Rastrea los cambios específicos del archivo
git add scripts/main.py

# 3. Congela el estado del archivo con un mensaje descriptivo
git commit -m "Explicación breve de lo que modificaste en el código"
```

---

## C. Ejecución Científica del Experimento

**El Problema de la Limpieza de Entorno con `sudo`**

El script requiere permisos de superusuario (`sudo`) para interactuar con el módulo `netem` del Kernel de Linux para alterar el tráfico de la interfaz loopback (`lo`). Sin embargo, por seguridad, sudo borra tus variables de entorno, haciendo que pierda el acceso a las librerías científicas instaladas en tu suite de Anaconda (`pandas`, `numpy`, `seaborn`).

**Comando de Ejecución Correcto**

Para forzar al sistema a ejecutar el experimento utilizando el intérprete de Python exacto de tu entorno de Conda, ejecuta el siguiente comando **desde la raíz del proyecto** (`~/proyecto_tls`):

```bash
sudo ~/miniconda3/envs/cripto/bin/python -u scripts/main.py
```

---

## D. Monitorización de Procesos en Segundo Plano

Dado que el script levanta y destruye servidores OpenSSL autónomos de manera masiva, puedes auditar la salud del sistema operativo abriendo otra pestaña de tu terminal de Ubuntu y corriendo las siguientes herramientas de diagnóstico:

### 1. Inspección en tiempo real de OpenSSL

Para ver de forma dinámica cómo nacen y mueren las solicitudes de conexión del cliente contra el servidor:

```bash
watch -n 0.5 "ps aux | grep openssl"
```
*Este comando refrescará la pantalla cada medio segundo (`-n 0.5`) listando únicamente los subprocesos de OpenSSL activos.*

### 2. Monitoreo de Generación de Resultados

Para validar que el script esté escribiendo correctamente los CSV de métricas limpias y crudas, así como el renderizado de gráficos estadísticos de Seaborn:

```bash
# Verificar la creación de reportes tabulares
ls -lh data/

# Verificar la creación de los diagramas analíticos
ls -lh plots/
```