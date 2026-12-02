import json
import os
import psycopg2

# Supabase Postgres connection
DATABASE_URL = os.getenv("DATABASE_URL")

MAX_SCANS_PER_USER = 200


def get_conn():
    return psycopg2.connect(DATABASE_URL)


# ---------------------------------------------------------------- scans

def save_scan(user_id: str, result: dict) -> bool:
    """
    Store one scan result and trim history to MAX_SCANS_PER_USER
    """

    conn = get_conn()
    cur = conn.cursor()

    try:
        # Insert scan
        cur.execute("""
            INSERT INTO scans
            (id, user_id, url, final_url, score, risk_level, result_json, scanned_at)
            VALUES (%s, %s, %s, %s, %s, %s, %s, NOW())
        """, (
            result["id"],
            user_id,
            result["url"],
            result.get("final_url"),
            result.get("score"),
            result.get("risk_level"),
            json.dumps(result)
        ))

        # Trim old scans (keep latest 200)
        cur.execute("""
            DELETE FROM scans
            WHERE user_id = %s
            AND id NOT IN (
                SELECT id FROM scans
                WHERE user_id = %s
                ORDER BY scanned_at DESC
                LIMIT %s
            )
        """, (user_id, user_id, MAX_SCANS_PER_USER))

        conn.commit()
        return True

    except Exception as e:
        conn.rollback()
        raise e

    finally:
        cur.close()
        conn.close()


def get_history(user_id: str, limit: int = MAX_SCANS_PER_USER):
    """
    Get user's scan history (newest first)
    """

    conn = get_conn()
    cur = conn.cursor()

    try:
        cur.execute("""
            SELECT result_json
            FROM scans
            WHERE user_id = %s
            ORDER BY scanned_at DESC
            LIMIT %s
        """, (user_id, limit))

        rows = cur.fetchall()

        return [r[0] for r in rows]

    finally:
        cur.close()
        conn.close()