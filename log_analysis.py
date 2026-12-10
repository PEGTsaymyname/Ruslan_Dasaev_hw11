"""Анализ и объединённая визуализация логов WinEventLog и DNS (BOTSv1)."""

import matplotlib.pyplot as plt
import pandas as pd
import seaborn as sns


SUSPICIOUS_EVENT_IDS = [4625, 4648, 4672, 4688, 4720, 4728, 4732, 7045, 1102]


def load_json_array(file_path: str) -> pd.DataFrame:
    """Загружает JSON-массив в DataFrame и нормализует структуру."""
    df = pd.read_json(file_path)

    if "result" in df.columns:
        df = pd.json_normalize(df["result"])

    df.columns = df.columns.str.strip()
    return df


def split_logs(df: pd.DataFrame) -> tuple[pd.DataFrame, pd.DataFrame]:
    """Разделяет общий датафрейм на логи WinEventLog и DNS."""
    source_cols = [
        c for c in ["sourcetype", "LogName", "source"] if c in df.columns
    ]
    if source_cols:
        col = source_cols[0]
        win_mask = df[col].astype(str).str.contains(
            "WinEventLog|Security|System", case=False, na=False
        )
        dns_mask = df[col].astype(str).str.contains(
            "dns|stream:dns", case=False, na=False
        )
        if win_mask.any() and dns_mask.any():
            return df[win_mask].copy(), df[dns_mask].copy()

    event_col = next(
        (c for c in ["EventID", "EventCode"] if c in df.columns), None
    )
    query_col = next(
        (c for c in ["QueryName", "query", "Name"] if c in df.columns), None
    )

    winevent_df = (
        df[df[event_col].notna()].copy() if event_col else pd.DataFrame()
    )
    dns_df = (
        df[df[query_col].notna()].copy() if query_col else pd.DataFrame()
    )

    return winevent_df, dns_df


def get_suspicious_win_events(winevent: pd.DataFrame) -> pd.Series:
    """Возвращает подсчёт подозрительных событий WinEventLog."""
    if winevent.empty:
        return pd.Series(dtype=int)

    event_col = next(
        (c for c in ["EventID", "EventCode"] if c in winevent.columns), None
    )
    if not event_col:
        return pd.Series(dtype=int)

    events = pd.to_numeric(winevent[event_col], errors="coerce").dropna()
    suspicious = events[events.isin(SUSPICIOUS_EVENT_IDS)].astype(int)
    labeled = "WinEvent: " + suspicious.astype(str)
    return labeled.value_counts()


def get_suspicious_dns_queries(dns: pd.DataFrame) -> pd.Series:
    """Возвращает подсчёт подозрительных DNS-запросов (с цифрами или поддоменами)."""
    if dns.empty:
        return pd.Series(dtype=int)

    query_col = next(
        (c for c in ["QueryName", "query", "Name"] if c in dns.columns), None
    )
    if not query_col:
        return pd.Series(dtype=int)

    queries = dns[query_col].dropna().astype(str).str.strip().str.lower()

    has_digits = queries.str.contains(r"\d", regex=True)
    has_subdomain = queries.str.count(r"\.") > 1

    suspicious = queries[has_digits | has_subdomain]
    labeled = "DNS: " + suspicious
    return labeled.value_counts()


def visualize_combined_top(
    win_counts: pd.Series, dns_counts: pd.Series, top_n: int = 10
) -> None:
    """Объединяет подозрительные события и строит общий график топ-N."""
    combined = pd.concat([win_counts, dns_counts]).sort_values(ascending=False)
    top_events = combined.head(top_n)

    if top_events.empty:
        print("Подозрительных событий для визуализации не найдено.")
        return

    print("Топ-10 подозрительных событий:\n", top_events, "\n")

    plt.style.use("ggplot")
    plt.figure(figsize=(10, 6))

    sns.barplot(
        x=top_events.values,
        y=top_events.index,
        hue=top_events.index,
        palette="viridis",
        legend=False,
    )

    plt.title("Top 10 Suspicious Events (WinEventLog & DNS)")
    plt.xlabel("Count")
    plt.ylabel("Event / Domain")
    plt.tight_layout()
    plt.savefig("top10_suspicious_events.png", dpi=300)
    plt.show()


def main() -> None:
    """Основная функция запуска анализа."""
    raw_df = load_json_array("botsv1.json")
    winevent_df, dns_df = split_logs(raw_df)

    win_counts = get_suspicious_win_events(winevent_df)
    dns_counts = get_suspicious_dns_queries(dns_df)

    visualize_combined_top(win_counts, dns_counts, top_n=10)


if __name__ == "__main__":
    main()
