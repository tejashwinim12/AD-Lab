import pytest

from backend.collectors.base_collector import BaseCollector


def test_base_collector_requires_collect_method():
    with pytest.raises(TypeError):
        BaseCollector()