package com.lalit.hymdall.service;

import com.lalit.hymdall.dto.LoginRequest;
import com.lalit.hymdall.dto.LoginResult;

public interface AuthenticationService {

    LoginResult authenticate(LoginRequest request);
}
