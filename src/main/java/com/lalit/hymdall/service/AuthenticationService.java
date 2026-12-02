package com.lalit.hymdall.service;

import com.lalit.hymdall.dto.LoginRequest;
import com.lalit.hymdall.dto.LoginResponse;

public interface AuthenticationService {

    LoginResponse authenticate(LoginRequest request);
}
