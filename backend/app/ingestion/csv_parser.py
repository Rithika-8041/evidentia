"""CSV parsing. Values stay as strings, so the stored original matches the file."""
import csv
import io


class ParseError(ValueError):
    pass


def parse_csv(text: str, max_rows: int, header: list[str] | None = None) -> list[dict]:
    csv.field_size_limit(1_000_000)
    reader = csv.reader(io.StringIO(text), strict=False)
    try:
        if header is None:
            header = next(reader, None)
        if not header or all(not h.strip() for h in header):
            raise ParseError("The CSV file has no header row.")
        header = [h.strip().lstrip("\ufeff") for h in header]
        duplicates = {h for h in header if header.count(h) > 1}
        if duplicates:
            # CIC-IDS2017 repeats "Fwd Header Length", so number the repeats instead of failing.
            seen: dict[str, int] = {}
            for i, h in enumerate(header):
                seen[h] = seen.get(h, 0) + 1
                if seen[h] > 1:
                    header[i] = f"{h}.{seen[h] - 1}"
        rows = []
        for values in reader:
            if not any(v.strip() for v in values):
                continue
            if len(values) != len(header):
                raise ParseError(f"Line {reader.line_num} has {len(values)} values but the header has {len(header)} columns.")
            rows.append(dict(zip(header, values)))
            if len(rows) > max_rows:
                raise ParseError(f"The file has more than {max_rows:,} rows. Split or sample it first.")
    except csv.Error as exc:
        raise ParseError(f"The file is not valid CSV: {exc}") from exc
    if not rows:
        raise ParseError("The CSV file has a header but no data rows.")
    return rows
