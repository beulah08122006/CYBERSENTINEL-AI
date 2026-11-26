import json
from pathlib import Path
from app.ml.training.train_intrusion import train_intrusion_model
from app.ml.training.train_malware import train_malware_model
from app.ml.training.train_phishing import train_phishing_model


def train_all_models() -> dict:
    ml_dir = Path(__file__).resolve().parents[1]
    models_dir = ml_dir / "models"
    models_dir.mkdir(parents=True, exist_ok=True)

    summary = {
        "phishing": train_phishing_model(ml_dir),
        "intrusion": train_intrusion_model(ml_dir),
        "malware": train_malware_model(ml_dir),
    }
    (models_dir / "model_registry.json").write_text(json.dumps(summary, indent=2))
    return summary


if __name__ == "__main__":
    result = train_all_models()
    print(json.dumps(result, indent=2))
