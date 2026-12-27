package com.rebirthroot;

public final class RebootOutcomeTest {
    public static void main(String[] args) {
        if (RebootOutcome.fromExitCode(0) != RebootOutcome.REQUESTED)
            throw new AssertionError("successful dispatch should be reported as requested");
        for (int error : new int[]{1, 126, 127, 130}) {
            if (RebootOutcome.fromExitCode(error) != RebootOutcome.REJECTED)
                throw new AssertionError("nonzero exit must not report success");
        }
        System.out.println("Reboot outcome fixture tests passed; no reboot command was run.");
    }
}
