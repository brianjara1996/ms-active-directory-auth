package com.prismamp.ldap.ldapgateway.config;

import org.springframework.core.MethodParameter;
import org.springframework.http.MediaType;
import org.springframework.http.converter.HttpMessageConverter;
import org.springframework.http.server.ServerHttpRequest;
import org.springframework.http.server.ServerHttpResponse;
import org.springframework.web.bind.annotation.ControllerAdvice;
import org.springframework.web.servlet.mvc.method.annotation.ResponseBodyAdvice;

@ControllerAdvice
public class HeaderModifierAdvice implements ResponseBodyAdvice<Object> {

	@Override
	public boolean supports(final MethodParameter returnType,
			final Class<? extends HttpMessageConverter<?>> converterType) {
		return true;
	}

	@Override
	public Object beforeBodyWrite(final Object body, final MethodParameter returnType,
			final MediaType selectedContentType, final Class<? extends HttpMessageConverter<?>> selectedConverterType,
			final ServerHttpRequest request, final ServerHttpResponse response) {

		String ACCESS_CONTROL_ALLOW_ORIGIN = System.getenv("ACCESS_CONTROL_ALLOW_ORIGIN");

		if (ACCESS_CONTROL_ALLOW_ORIGIN != null && !ACCESS_CONTROL_ALLOW_ORIGIN.equals(""))
			response.getHeaders().add("Access-Control-Allow-Origin", ACCESS_CONTROL_ALLOW_ORIGIN.replaceAll("[\\\\]", ""));
		return body;
	}
}