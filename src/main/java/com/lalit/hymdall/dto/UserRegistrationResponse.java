package com.lalit.hymdall.dto;

import java.time.LocalDateTime;
import java.util.UUID;

public record UserRegistrationResponse(
        UUID id,
        String name,
        String email,
        LocalDateTime createdAt
) {
}
