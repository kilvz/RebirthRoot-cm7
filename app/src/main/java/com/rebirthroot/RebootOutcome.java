package com.rebirthroot;

/** Reports only request outcome, not proof of a restart. */
enum RebootOutcome {
    REQUESTED, REJECTED, UNCONFIRMED, UNAVAILABLE;

    static RebootOutcome fromExitCode(int exitCode) {
        return exitCode == 0 ? REQUESTED : REJECTED;
    }
}
