package com.commerce.auth.exception;

/** Another service did not answer. Answered with 503. */
public class ServiceUnavailableException extends RuntimeException {

    public ServiceUnavailableException(String message) {
        super(message);
    }
}
