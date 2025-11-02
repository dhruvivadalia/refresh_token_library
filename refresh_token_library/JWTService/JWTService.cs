using Microsoft.Extensions.Configuration;
using Microsoft.IdentityModel.Tokens;
using System.IdentityModel.Tokens.Jwt;
using System.Security.Claims;
using System.Text;

namespace refresh_token_library.JWTService
{
    public class JWTService(IConfiguration config)
    {
        private readonly string _issuer = config["Jwt:Issuer"]!;
        private readonly string _audience = config["Jwt:Audience"]!;
        private readonly string _key = config["Jwt:Key"]!;

        // 🔹 Generate short-lived Access Token (5 minutes)
        public (string token, DateTime expiresAt) GenerateAccessToken(string phone)
        {
            var claims = new[]
            {
                new Claim(JwtRegisteredClaimNames.Sub, phone),
                new Claim(ClaimTypes.NameIdentifier, phone),
                new Claim(JwtRegisteredClaimNames.Jti, Guid.NewGuid().ToString()),
                new Claim("token_type", "access")
            };

            var key = new SymmetricSecurityKey(Encoding.UTF8.GetBytes(_key));
            var creds = new SigningCredentials(key, SecurityAlgorithms.HmacSha256);

            var expires = DateTime.UtcNow.AddMinutes(5);

            var token = new JwtSecurityToken(
                issuer: _issuer,
                audience: _audience,
                claims: claims,
                expires: expires,
                signingCredentials: creds
            );

            return (new JwtSecurityTokenHandler().WriteToken(token), expires);
        }

        // 🔹 Generate long-lived Refresh Token (7 days)
        public (string token, DateTime expiresAt) GenerateRefreshToken(string phone)
        {
            var claims = new[]
            {
                new Claim(JwtRegisteredClaimNames.Sub, phone),
                new Claim(ClaimTypes.NameIdentifier, phone),
                new Claim(JwtRegisteredClaimNames.Jti, Guid.NewGuid().ToString()),
                new Claim("token_type", "refresh")
            };

            var key = new SymmetricSecurityKey(Encoding.UTF8.GetBytes(_key));
            var creds = new SigningCredentials(key, SecurityAlgorithms.HmacSha256);

            var expires = DateTime.UtcNow.AddDays(7);

            var token = new JwtSecurityToken(
                issuer: _issuer,
                audience: _audience,
                claims: claims,
                expires: expires,
                signingCredentials: creds
            );

            return (new JwtSecurityTokenHandler().WriteToken(token), expires);
        }

        // 🔹 Validate refresh token & issue new tokens (rotation)
        public (string accessToken, DateTime accessExpiresAt, string refreshToken, DateTime refreshExpiresAt)
            RefreshAccessToken(string refreshToken)
        {
            var tokenHandler = new JwtSecurityTokenHandler();
            var key = Encoding.UTF8.GetBytes(_key);

            try
            {
                var principal = tokenHandler.ValidateToken(refreshToken, new TokenValidationParameters
                {
                    ValidateIssuerSigningKey = true,
                    IssuerSigningKey = new SymmetricSecurityKey(key),
                    ValidateIssuer = true,
                    ValidateAudience = true,
                    ValidIssuer = _issuer,
                    ValidAudience = _audience,
                    ClockSkew = TimeSpan.Zero
                }, out SecurityToken validatedToken);

                var jwt = validatedToken as JwtSecurityToken;
                if (jwt == null || !jwt.Claims.Any(c => c.Type == "token_type" && c.Value == "refresh"))
                    throw new SecurityTokenException("Invalid refresh token");

                var phone = principal.FindFirst(ClaimTypes.NameIdentifier)?.Value;
                if (string.IsNullOrEmpty(phone))
                    throw new SecurityTokenException("Missing user identity");

                // 🔹 Generate new access token
                var (accessToken, accessExpiresAt) = GenerateAccessToken(phone);

                // 🔹 Rotate refresh token (best practice)
                var (newRefreshToken, refreshExpiresAt) = GenerateRefreshToken(phone);

                return (accessToken, accessExpiresAt, newRefreshToken, refreshExpiresAt);
            }
            catch
            {
                throw new SecurityTokenException("Invalid or expired refresh token");
            }
        }
    }
}
