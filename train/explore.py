import pandas as pd

df = pd.read_excel("data/features_matrix.csv.xlsx")
print(df.shape)
print(df.columns.tolist())
print("\nFlag value counts:")
print(df["flag"].value_counts(dropna=False))
site_columns = [
    column
    for column in df.columns
    if any(term in column.lower() for term in ("site", "domain", "host", "url"))
]
print("\nPossible website columns:", site_columns)
print(df.head())