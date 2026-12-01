import json

from lib.detectors.elastic import ElasticDetector


class SearchClient:
    def __init__(self, responses):
        self.responses = list(responses)
        self.calls = []

    def search(self, **kwargs):
        self.calls.append(kwargs)
        return self.responses.pop(0)


def elastic_detector(responses):
    detector = object.__new__(ElasticDetector)
    detector.client = SearchClient(responses)
    detector.index_pattern = "alerts-*"
    detector.debug = False
    detector.is_available = lambda: True
    return detector


def hit(parent_pid):
    return {
        "_id": "alert-1",
        "_source": {
            "kibana.alert.rule.name": "Potential Process Creation via ShellCode",
            "process": {
                "name": "calc.exe",
                "pid": 9000,
                "parent": {
                    "name": "python.exe",
                    "pid": parent_pid,
                    "command_line": r"python C:\run\loader_2.py",
                },
            },
        },
    }


def test_elastic_query_correlates_loader_or_child_alert_to_pid():
    detector = elastic_detector([{"hits": {"hits": []}}])

    detector.check_detection(
        process_name="loader_2.py",
        process_id=1234,
        file_path=r"C:\run\loader_2.py",
        use_smart_filtering=False,
    )

    must_clauses = detector.client.calls[0]["body"]["query"]["bool"]["must"]
    encoded = json.dumps(must_clauses)
    assert '"process.pid": 1234' in encoded
    assert '"process.parent.pid": 1234' in encoded


def test_elastic_fallback_rejects_alert_from_previous_retry_pid():
    detector = elastic_detector([
        {"hits": {"hits": []}},
        {"hits": {"hits": [hit(parent_pid=2222)]}},
    ])

    results = detector.check_detection(
        process_name="loader_2.py",
        process_id=1234,
        file_path=r"C:\run\loader_2.py",
    )

    assert results == []


def test_elastic_fallback_accepts_current_pid_and_records_alert_id():
    detector = elastic_detector([
        {"hits": {"hits": []}},
        {"hits": {"hits": [hit(parent_pid=1234)]}},
    ])

    results = detector.check_detection(
        process_name="loader_2.py",
        process_id=1234,
        file_path=r"C:\run\loader_2.py",
    )

    assert len(results) == 1
    assert results[0].details["alert_id"] == "alert-1"


def test_raw_debug_hits_are_written_only_inside_session(tmp_path, monkeypatch):
    detector = elastic_detector([
        {"hits": {"hits": []}},
        {"hits": {"hits": [hit(parent_pid=1234)]}},
    ])
    detector.debug = True
    monkeypatch.chdir(tmp_path)
    session_dir = tmp_path / "output" / "session"

    detector.check_detection(
        process_name="loader_2.py",
        process_id=1234,
        file_path=r"C:\run\loader_2.py",
        debug_output_dir=str(session_dir),
    )

    assert (session_dir / "elastic_raw_hits_pid_1234.json").exists()
    assert not (tmp_path / "elastic_raw_hits.json").exists()
