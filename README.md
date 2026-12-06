# NetFlow-Anomaly-Hunter

Monitor de conexiones IPv4 TCP salientes y detector conductual de anomalías de red en Linux, construido con **eBPF/BCC** (`kprobe/tcp_v4_connect`) para la captura en el kernel y **Python** (`FlowTracker`) para el seguimiento de flujos en espacio de usuario.

## Arquitectura (Sala Blanca)

* **Capa Kernel (`bpf_source` en `src/netflow_hunter.py`):**
  * Se adjunta a `kprobe/tcp_v4_connect`.
  * Valida `AF_INET` y extrae `daddr` y `dport` desde `struct sockaddr_in *uaddr`, junto con `pid`, `ppid`, `uid` y `comm`.
  * Envía eventos estructurados mediante `BPF_PERF_OUTPUT` (`net_flow_events`).
* **Capa de Flujos en Espacio de Usuario (`FlowTracker`):**
  * Agrupa conexiones por clave `(proceso, ip_destino, puerto_destino)`.
  * Mantiene una ventana deslizante (`VENTANA_SEGUNDOS`, por defecto `10.0s`) por proceso para calcular:
    * **Ráfaga de flujo (`rafaga_flujo`):** repeticiones hacia el mismo destino dentro de la ventana.
    * **Dispersión de puertos (`dispersion_puertos`):** cantidad de puertos distintos contactados por el proceso en la ventana.
  * Clasifica severidades (`INFO`, `ALERTA`, `CRITICO`) según puertos base, puertos de alto riesgo (`1337`, `4444`, `6667`, `6697`, `9001`, `31337`), ráfagas y dispersión.

## Estructura del Repositorio

```text
NetFlow-Anomaly-Hunter/
├── src/
│   └── netflow_hunter.py
├── tests/
│   └── test_flow_tracker.py
└── README.md