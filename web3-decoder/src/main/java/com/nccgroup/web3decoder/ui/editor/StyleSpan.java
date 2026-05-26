package com.nccgroup.web3decoder.ui.editor;

import java.util.Objects;

/** A half-open [start, end) range of document text and the style it should get. */
public final class StyleSpan {
    public final int start;
    public final int end; // exclusive
    public final StyleKind kind;

    public StyleSpan(int start, int end, StyleKind kind) {
        this.start = start;
        this.end = end;
        this.kind = kind;
    }

    public int length() {
        return end - start;
    }

    @Override
    public boolean equals(Object o) {
        if (this == o) return true;
        if (!(o instanceof StyleSpan)) return false;
        StyleSpan s = (StyleSpan) o;
        return start == s.start && end == s.end && kind == s.kind;
    }

    @Override
    public int hashCode() {
        return Objects.hash(start, end, kind);
    }

    @Override
    public String toString() {
        return kind + "[" + start + "," + end + ")";
    }
}
