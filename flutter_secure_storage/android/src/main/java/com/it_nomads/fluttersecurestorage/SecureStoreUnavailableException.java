package com.it_nomads.fluttersecurestorage;

/** The store could not be opened now, so nothing can be said about its entries, not that they are missing either. */
class SecureStoreUnavailableException extends Exception {

    /** The code of the error that the app gets. */
    static final String CODE = "SecureStoreUnavailable";

    SecureStoreUnavailableException(Exception failure) {
        super(kindsOf(failure), failure);
    }

    /** Without their messages: the app may report this text. */
    private static String kindsOf(Throwable failure) {
        final StringBuilder kinds = new StringBuilder(failure.getClass().getSimpleName());
        for (Throwable cause = failure.getCause(); cause != null; cause = cause.getCause()) {
            kinds.append(" < ").append(cause.getClass().getSimpleName());
        }
        return kinds.toString();
    }
}
