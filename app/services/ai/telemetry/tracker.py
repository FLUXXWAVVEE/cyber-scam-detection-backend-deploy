import time
from typing import Dict, Any, Optional

class PipelineTelemetryTracker:
    """Tracks latency metrics, outages, and execution status across pipeline stages."""
    
    def __init__(self):
        self.start_time: float = 0.0
        self.latencies: Dict[str, float] = {}
        self.failures: Dict[str, str] = {}
        self.provider_status: Dict[str, str] = {}
        
    def start(self):
        """Starts timing the overall pipeline execution."""
        self.start_time = time.perf_counter()
        
    def record_latency(self, component: str, start: float):
        """Calculates and stores execution time of a specific pipeline component."""
        duration = (time.perf_counter() - start) * 1000.0  # convert to ms
        self.latencies[component] = round(duration, 2)
        
    def record_failure(self, component: str, reason: str):
        """Records error reason flags for debugging."""
        self.failures[component] = reason
        
    def record_provider_availability(self, provider: str, status: str):
        """Records individual third-party provider online status."""
        self.provider_status[provider] = status
        
    def compile_telemetry(self) -> Dict[str, Any]:
        """Returns collected telemetry metrics dictionary."""
        total_duration = 0.0
        if self.start_time > 0:
            total_duration = (time.perf_counter() - self.start_time) * 1000.0
            
        return {
            "total_latency_ms": round(total_duration, 2),
            "component_latencies_ms": self.latencies,
            "component_failures": self.failures,
            "provider_status": self.provider_status
        }
class TelemetryContext:
    """Context manager wrapper tracking single component execution block."""
    def __init__(self, tracker: PipelineTelemetryTracker, component: str):
        self.tracker = tracker
        self.component = component
        self.start_time = 0.0
        
    def __enter__(self):
        self.start_time = time.perf_counter()
        return self
        
    def __exit__(self, exc_type, exc_val, exc_tb):
        self.tracker.record_latency(self.component, self.start_time)
        if exc_val is not None:
            self.tracker.record_failure(self.component, str(exc_val))
