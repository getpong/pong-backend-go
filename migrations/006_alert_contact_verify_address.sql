-- Bind each pending email verification token to the address it was mailed
-- to: a token verifies the contact only while its value still equals
-- verify_address. Existing pending tokens get '' and no longer verify
-- anything (the user presses Resend), because the address they were mailed
-- to is not known.
ALTER TABLE alert_contacts ADD COLUMN verify_address TEXT NOT NULL DEFAULT '';
