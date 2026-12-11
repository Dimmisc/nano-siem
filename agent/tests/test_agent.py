from unittest.mock import Mock, patch

from agent import agent as agent_module


def test_file_offsets(tmp_path):
    offsets_path = tmp_path / "offsets.json"
    log_path = str(tmp_path / "access.log")

    offset_class1 = agent_module.FileOffsets(str(offsets_path))
    assert offset_class1.get_offset(log_path) == 0

    offset_class1.set_offset(log_path, 17)

    offset_class2 = agent_module.FileOffsets(str(offsets_path))
    assert offset_class2.get_offset(log_path) == 17


def test_send_batch():
    response = Mock()
    requests_mock = Mock()
    requests_mock.post.return_value = response
    requests_mock.exceptions = agent_module.requests.exceptions

    with patch.object(agent_module, "requests", requests_mock):
        agent_module.send_batch("nginx", ["entry one", "entry two"])

    response.raise_for_status.assert_called_once_with()
    requests_mock.post.assert_called_once_with(
        agent_module.SOC_URL,
        json={
            "hostname": agent_module.HOSTNAME,
            "source": "nginx",
            "logs": ["entry one", "entry two"],
        },
        headers={"X-Agent-Token": agent_module.AGENT_TOKEN},
    )


def test_send_batch_retries_then_succeeds():
    response = Mock()
    requests_mock = Mock()
    requests_mock.exceptions = agent_module.requests.exceptions
    requests_mock.post.side_effect = [
        agent_module.requests.exceptions.ConnectionError("temporary failure"),
        response,
    ]
    time_mock = Mock()

    with (
        patch.object(agent_module, "requests", requests_mock),
        patch.object(agent_module, "time", time_mock),
    ):
        agent_module.send_batch("ssh", ["entry"])

    assert requests_mock.post.call_count == 2
    assert time_mock.sleep.call_count == 1
    time_mock.sleep.assert_called_once_with(2)
    response.raise_for_status.assert_called_once_with()


def test_resumes_tailing_files(tmp_path):
    log_path = tmp_path / "access.log"
    existing_str = "already sent\nnew entry\n"
    log_path.write_text(existing_str)
    saved_offset = len("already sent\n")

    stop_event = Mock()
    stop_event.is_set.side_effect = [False, False, True]
    offsets_class = Mock()
    offsets_class.get_offset.return_value = saved_offset
    send_batch = Mock()
    time_mock = Mock()

    with (
        patch.object(agent_module, "stop_event", stop_event),
        patch.object(agent_module, "file_offsets", offsets_class),
        patch.object(agent_module, "send_batch", send_batch),
        patch.object(agent_module, "time", time_mock),
    ):
        agent_module.tail_file(str(log_path), "nginx")

    send_batch.assert_called_once_with("nginx", ["new entry"])
    offsets_class.set_offset.assert_called_once_with(
        str(log_path), len(existing_str)
    )


