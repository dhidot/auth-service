package com.commerce.auth.career;

/** Career Service, which holds the user's applications, notes, and CV. */
public interface CareerDataClient {

    /**
     * Deletes all of the user's career data, including the CV file.
     * Uses the user's own access token, so Career deletes only that user's data.
     * Throws if Career does not confirm.
     */
    void deleteAllData(String accessToken);
}
