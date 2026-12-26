#version 450

layout(binding = 0) uniform sampler2D sceneTex;

layout(push_constant) uniform PostProcessPC {
	vec4 params0; // (warmth 0..1, brightness 0.05..2.0, contrast, saturation)
	vec4 params1; // (vignette, ditherStrength, vpW, vpH)
} pc;

layout(location = 0) in vec2 vUV;
layout(location = 0) out vec4 outColor;

vec3 srgbToLinear(vec3 c) {
	vec3 lo = c / 12.92;
	vec3 hi = pow((c + 0.055) / 1.055, vec3(2.4));
	return mix(lo, hi, step(vec3(0.04045), c));
}

vec3 linearToSrgb(vec3 c) {
	c = max(c, vec3(0.0));
	vec3 lo = c * 12.92;
	vec3 hi = 1.055 * pow(c, vec3(1.0 / 2.4)) - 0.055;
	return mix(lo, hi, step(vec3(0.0031308), c));
}

// Interleaved gradient noise for subtle 8-bit debanding.
float ign(vec2 p) {
	return fract(52.9829189 * fract(dot(p, vec2(0.06711056, 0.00583715))));
}

void main() {
	vec3 srgb = texture(sceneTex, vUV).rgb;

	float warmth = clamp(pc.params0.x, 0.0, 1.0);
	float brightness = clamp(pc.params0.y, 0.05, 2.0);
	float contrast = clamp(pc.params0.z, 0.25, 2.5);
	float saturation = clamp(pc.params0.w, 0.0, 2.5);
	float vignette = clamp(pc.params1.x, 0.0, 1.0);
	float dither = max(pc.params1.y, 0.0);

	bool identity = (warmth <= 1e-4 && abs(brightness - 1.0) <= 1e-4 &&
	                 abs(contrast - 1.0) <= 1e-4 && abs(saturation - 1.0) <= 1e-4 &&
	                 vignette <= 1e-4);

	if (!identity) {
		vec3 lin = srgbToLinear(clamp(srgb, 0.0, 1.0));

		// Physically-motivated white-balance warmth (Night Light: 6500K -> ~3600K).
		// Preserves pure black (0, 0, 0) while shifting highlights warm amber.
		if (warmth > 1e-4) {
			vec3 gain = vec3(1.0, mix(1.0, 0.80, warmth), mix(1.0, 0.54, warmth));
			lin *= gain;
		}

		// Perceptually smooth brightness scaling in linear light.
		if (abs(brightness - 1.0) > 1e-4) {
			lin *= pow(brightness, 1.6);
		}

		// Saturation in linear Rec.709 luminance space.
		if (abs(saturation - 1.0) > 1e-4) {
			float luma = dot(lin, vec3(0.2126, 0.7152, 0.0722));
			lin = max(mix(vec3(luma), lin, saturation), vec3(0.0));
		}

		// Optional subtle edge vignette.
		if (vignette > 1e-4) {
			vec2 centered = vUV * 2.0 - 1.0;
			float r2 = dot(centered, centered);
			lin *= mix(1.0, clamp(1.0 - r2 * 0.35, 0.4, 1.0), vignette);
		}

		srgb = linearToSrgb(lin);

		// Contrast around display-referred mid-gray (0.5).
		if (abs(contrast - 1.0) > 1e-4) {
			srgb = (srgb - 0.5) * contrast + 0.5;
		}
	}

	if (dither > 1e-6) {
		vec2 px = vUV * pc.params1.zw;
		float n = ign(px) - ign(px + vec2(17.0, 31.0)); // triangular PDF in [-1, 1]
		// Do not disturb pure 0 or pure 1 values.
		vec3 interior = step(vec3(0.002), srgb) * step(srgb, vec3(0.998));
		srgb += interior * (n * dither);
	}

	outColor = vec4(clamp(srgb, 0.0, 1.0), 1.0);
}
