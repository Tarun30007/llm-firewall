from app.detectors.entropy_detector import detect


def test_normal_entropy():

    entropy, score = detect(
        "Explain phishing attacks"
    )

    assert entropy > 0


def test_high_entropy():

    entropy, score = detect(
        "a8F!k29#LmP0xYzQ7R$T"
    )

    assert entropy > 0