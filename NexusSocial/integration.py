import json
import os
import sys
from pathlib import Path

ROOT=Path(__file__).resolve().parent
sys.path.insert(0,str(ROOT.parent))
from shared.verity_sdk import Client, authenticate


def configuration():
    return json.loads(Path(os.getenv('NEXUS_INTEGRATION_CONFIG',ROOT/'data/integration.json')).read_text())


def call(path,body):
    config=configuration()
    return Client(config['api_origin'],config['application_id'],config['secret']).call('/api/integration/'+path,body)
