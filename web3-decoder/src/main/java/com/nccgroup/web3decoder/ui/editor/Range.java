package com.nccgroup.web3decoder.ui.editor;

import java.util.Objects;

/** A half-open [start, end) match range. */
public final class Range {
    public final int start;
    public final int end; // exclusive

    public Range(int start, int end) {
        if (end < start) {
            throw new IllegalArgumentException("end < start: " + start + ", " + end);
        }
        this.start = start;
        this.end = end;
    }

    @Override
    public boolean equals(Object o) {
        if (this == o) return true;
        if (!(o instanceof Range)) return false;
        Range r = (Range) o;
        return start == r.start && end == r.end;
    }

    @Override
    public int hashCode() {
        return Objects.hash(start, end);
    }

    @Override
    public String toString() {
        return "[" + start + "," + end + ")";
    }
}
