using Microsoft.AspNetCore.Http;
using Microsoft.AspNetCore.Mvc;
using Microsoft.IdentityModel.Tokens;
using refresh_token_library.DTO;
using refresh_token_library.JWTService;
using System.Numerics;

namespace refresh_token.Controllers
{
    [Route("")]
    [ApiController]
    public class Demo(JWTService t) : ControllerBase
    {
        private readonly JWTService _t = t;

        [HttpPost("login")]
        public IActionResult Login([FromBody] LoginDto dto)
        {

            var users = new[]
{
    new { User_Phone = "9999999999", User_Password = "Dhruvi@123" },
    new { User_Phone = "8888888888", User_Password = "Dhruvi@123" }
};

            // find the matching user based on phone
            var user = users.FirstOrDefault(u => u.User_Phone == dto.User_Phone);

            if (user == null)
            {
                var msg = "Account not found";
                return BadRequest(msg);
            }
            if (dto.User_Password != user.User_Password)
            {
                var message = "Invalid Username/Password. Enter Again";
                return BadRequest(message);
            }

            var (accessToken, accessExpiresAt) = _t.GenerateAccessToken(user.User_Phone);
            var (refreshToken, refreshExpiresAt) = _t.GenerateRefreshToken(user.User_Phone);


            var user_Info = new
            {
                user.User_Phone,
                accessToken,
                accessExpiresAt,
                refreshToken,
                refreshExpiresAt
            };

            return Ok(user_Info);
        }
        public class RefreshRequest
        {
            public string RefreshToken { get; set; } = string.Empty;
        }

        [HttpPost("refresh-token")]
        public IActionResult RefreshToken([FromBody] RefreshRequest request)
        {
            try
            {
                var (accessToken, accessExpiresAt, newRefreshToken, refreshExpiresAt) =
                    _t.RefreshAccessToken(request.RefreshToken);

                return Ok(new
                {
                    accessToken,
                    accessExpiresAt,
                    refreshToken = newRefreshToken,
                    refreshExpiresAt
                });
            }
            catch (SecurityTokenException ex)
            {
                return Unauthorized(new { message = ex.Message });
            }
        }

    }

}
