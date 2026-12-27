def attend_gate(scan, valid, lock):
    """DEF logic: ATTEND = SCAN AND VALID AND (NOT LOCK)"""
    return scan & valid & (1 - lock)
