package com.example.security_service.FeignClient;


import org.springframework.cloud.openfeign.FeignClient;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.PathVariable;

import java.util.Map;

@FeignClient(name = "chercheurClient", url = "${chercheur.service.url}")
public interface ChercheurClient {

    @GetMapping("/v1/chercheurs/email/{email}")
    Map<String, Object> getByEmail(@PathVariable("email") String email);
}
