"""Gateway health watchdog (CORE-018): heartbeat, graceful drain, GATEWAY_DEGRADED breaker."""
from .alerts import ALERT_URL_ENV, AlertEmitter, AlertResult, build_payload, format_ntfy, format_webhook
from .breaker import GATEWAY_DEGRADED, HEALTHY, BreakerConfig, GatewayBreaker
from .drain import DrainCoordinator, DrainingError, DrainTimeoutError
from .heartbeat import HEARTBEAT_INTERVAL_S, HeartbeatEvaluator, HeartbeatReport
from .probes import GATEWAY_ALIVE, TAILSCALE_UP, CallableProbe, ProbeResult, run_probe

__all__ = ["ALERT_URL_ENV", "AlertEmitter", "AlertResult", "BreakerConfig", "CallableProbe", "DrainCoordinator",
           "DrainTimeoutError", "DrainingError", "GATEWAY_ALIVE", "GATEWAY_DEGRADED", "GatewayBreaker", "HEALTHY",
           "HEARTBEAT_INTERVAL_S", "HeartbeatEvaluator", "HeartbeatReport", "ProbeResult", "TAILSCALE_UP",
           "build_payload", "format_ntfy", "format_webhook", "run_probe"]
