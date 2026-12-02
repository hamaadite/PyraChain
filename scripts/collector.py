import os
import yaml
from elasticsearch import Elasticsearch


def load_config():
    config_path = "config/settings.yaml"

    with open(config_path, "r", encoding="utf-8") as file:
        return yaml.safe_load(file)


def connect_elasticsearch(config):
    password = os.getenv("ES_PASSWORD")

    if not password:
        raise RuntimeError("ES_PASSWORD environment variable is not set.")

    es_config = config["elasticsearch"]

    client = Elasticsearch(
        es_config["hosts"],
        basic_auth=("elastic", password),
        verify_certs=es_config["verify_certs"],
        ssl_show_warn=False,
        request_timeout=es_config["request_timeout"],
    )

    return client


def main():
    config = load_config()
    client = connect_elasticsearch(config)

    if not client.ping():
        raise RuntimeError("Elasticsearch connection failed.")

    print("[+] Elasticsearch connection successful.")

    index_pattern = config["elasticsearch"]["index"]

    response = client.search(
        index=index_pattern,
        size=5,
        sort=[{"@timestamp": {"order": "desc"}}],
    )

    print(f"[+] Total matching events: {response['hits']['total']['value']}")
    print("[+] Latest sample events:")

    for hit in response["hits"]["hits"]:
        event = hit["_source"]

        print({
            "timestamp": event.get("@timestamp"),
            "host": event.get("host", {}).get("name"),
            "process": event.get("process", {}).get("name"),
            "dataset": event.get("event", {}).get("dataset"),
        })


if __name__ == "__main__":
    main()
