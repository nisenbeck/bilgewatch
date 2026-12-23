import pytest


@pytest.hookimpl(wrapper=True)
def pytest_runtest_makereport(item, call):
    """Tells the fixtures if the test failed, so that they can make a screenshot."""
    report = yield
    if report.failed:
        item.failed = True
    return report
