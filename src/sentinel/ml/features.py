
import pandas as pd

SEVERITY_MAPPING = {
    "low": 1,
    "medium": 2,
    "high": 3,
    "critical": 4,
}


def extract_features(events):
    dataframe = pd.DataFrame(events)

    if dataframe.empty:
        return pd.DataFrame(columns=["severity_score"])

    dataframe["severity_score"] = (
        dataframe["severity"].map(SEVERITY_MAPPING)
    )

    return dataframe[["severity_score"]]
