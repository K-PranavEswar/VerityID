import argparse
import json
from app.services.data_pipeline.pipeline import Config, submit
from app.services.data_pipeline.storage import active


def main():
    parser = argparse.ArgumentParser(
        description="Build the isolated VerityID synthetic training dataset."
    )
    defaults = Config()
    for name, kind in [
        ("accounts", int),
        ("sessions", int),
        ("fraud_percent", float),
        ("suspicious_percent", float),
        ("seed", int),
    ]:
        parser.add_argument(
            "--" + name.replace("_", "-"), type=kind, default=getattr(defaults, name)
        )
    parser.add_argument(
        "--replace", action="store_true", help="Confirm replacing the active dataset"
    )
    args = vars(parser.parse_args())
    current = active()
    replace = args.pop("replace")
    print(
        json.dumps(
            submit(
                "generate",
                Config(**args),
                current.name if current and replace else None,
            ),
            indent=2,
        )
    )


if __name__ == "__main__":
    main()
