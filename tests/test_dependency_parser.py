from services.dependency_parser import parse_requirements

def test_valid_and_comments():
    deps, issues = parse_requirements(" # hi\nrequests==2.19.0 # pin\n Flask == 2.0.0 \n")
    assert deps == [{"name":"requests","version":"2.19.0"},{"name":"Flask","version":"2.0.0"}]
    assert issues == []

def test_unsupported_duplicate_and_empty():
    deps, issues = parse_requirements("-e .\nx>=1\nfoo==1; python_version<'3'\nfoo==1\n")
    assert deps == [{"name":"foo","version":"1"}]
    assert len(issues) == 3
    assert parse_requirements(" # empty\n") == ([], [])
