package com.lalit.hymdall.dto;

import java.time.Instant;

public record GeneratedToken(
        String token,
        Instant expiresAt
) {}
