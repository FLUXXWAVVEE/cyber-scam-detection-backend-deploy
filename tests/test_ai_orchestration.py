from app.dependencies.services import get_orchestrator
from app.schemas.common import InputType, ComponentStatusState

def test_pipeline_orchestration_text(monkeypatch):
    from app.core.config import settings
    monkeypatch.setattr(settings, "ML_ENABLED", True)
    monkeypatch.setattr(settings, "NLP_ENABLED", True)
    
    orchestrator = get_orchestrator()
    response = orchestrator.analyze(
        input_type=InputType.SMS,
        request_id="test-req-123",
        content="Action required: your account is locked immediately. verify details."
    )
    
    assert response.request_id == "test-req-123"
    # Predictions/Risk mapped
    assert response.risk_level in ("low", "medium", "high")
    assert response.risk_score >= 0
    assert len(response.indicators) > 0
    
    # Telemetry verified
    assert response.component_statuses["nlp"] == ComponentStatusState.COMPLETED
    assert response.component_statuses["indicators"] == ComponentStatusState.COMPLETED
    assert response.component_statuses["ocr"] == ComponentStatusState.SKIPPED
